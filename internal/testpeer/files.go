package testpeer

import (
	"path"
	"sort"
	"strings"
	"sync"

	"github.com/klauspost/compress/zstd"

	"github.com/bropines/rdcli/internal/pb"
)

// FS is the device's file system (POSIX paths), shared by its file
// transfer sessions.
type FS struct {
	mu    sync.Mutex
	home  string
	files map[string]fsFile
	dirs  map[string]bool
}

type fsFile struct {
	data  []byte
	mtime uint64
}

func newFS(home string, files map[string]string) *FS {
	fs := &FS{home: home, files: map[string]fsFile{}, dirs: map[string]bool{}}
	fs.mkdirAll(home)
	for p, d := range files {
		fs.put(p, []byte(d), 1_700_000_000)
	}
	return fs
}

// File returns a file's content.
func (fs *FS) File(p string) ([]byte, bool) {
	fs.mu.Lock()
	defer fs.mu.Unlock()
	f, ok := fs.files[p]
	return f.data, ok
}

// Dir reports whether a folder exists.
func (fs *FS) Dir(p string) bool {
	fs.mu.Lock()
	defer fs.mu.Unlock()
	return fs.dirs[p]
}

func (fs *FS) mkdirAll(dir string) {
	for d := dir; d != "/" && d != "." && d != "" && !fs.dirs[d]; d = path.Dir(d) {
		fs.dirs[d] = true
	}
}

func (fs *FS) put(p string, data []byte, mtime uint64) {
	fs.mkdirAll(path.Dir(p))
	fs.files[p] = fsFile{data: data, mtime: mtime}
}

func (fs *FS) abs(p string) string {
	if p == "" {
		return fs.home
	}
	if !strings.HasPrefix(p, "/") {
		return path.Join(fs.home, p)
	}
	return path.Clean(p)
}

func (fs *FS) children(dir string) []*pb.FileEntry {
	var out []*pb.FileEntry
	for p, f := range fs.files {
		if path.Dir(p) == dir {
			out = append(out, &pb.FileEntry{EntryType: pb.FileType_File, Name: path.Base(p), Size: uint64(len(f.data)), ModifiedTime: f.mtime})
		}
	}
	for p := range fs.dirs {
		if p != dir && path.Dir(p) == dir {
			out = append(out, &pb.FileEntry{EntryType: pb.FileType_Dir, Name: path.Base(p)})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

// fileSession serves one FILE_TRANSFER session the way RustDesk's
// connection.rs and fs.rs do, for single files and folders.
type fileSession struct {
	p      *pconn
	fs     *FS
	enc    *zstd.Encoder
	dec    *zstd.Decoder
	reads  map[int32]*fsRead
	writes map[int32]*fsWrite
}

type fsRead struct {
	id      int32
	path    string
	entries []*pb.FileEntry
	n       int
}

type fsWrite struct {
	id    int32
	path  string
	files []*pb.FileEntry
	cur   int
	buf   []byte
}

func (s *Server) serveFiles(p *pconn) {
	enc, _ := zstd.NewWriter(nil)
	dec, _ := zstd.NewReader(nil)
	defer dec.Close()
	fsess := &fileSession{p: p, fs: s.FS, enc: enc, dec: dec, reads: map[int32]*fsRead{}, writes: map[int32]*fsWrite{}}
	// A real device lists the home folder unasked after the login.
	fsess.readDir(0, "")
	for {
		m, err := p.recv()
		if err != nil {
			return
		}
		if td := m.GetTestDelay(); td != nil && td.FromClient {
			p.send(m)
			continue
		}
		fsess.fs.mu.Lock()
		out := fsess.handle(m)
		fsess.fs.mu.Unlock()
		for _, o := range out {
			if p.send(o) != nil {
				return
			}
		}
	}
}

func response(r *pb.FileResponse) *pb.Message {
	return &pb.Message{Union: &pb.Message_FileResponse{FileResponse: r}}
}

func fileErr(id int32, text string, n int32) *pb.Message {
	return response(&pb.FileResponse{Union: &pb.FileResponse_Error{Error: &pb.FileTransferError{Id: id, Error: text, FileNum: n}}})
}

func fileDone(id, n int32) *pb.Message {
	return response(&pb.FileResponse{Union: &pb.FileResponse_Done{Done: &pb.FileTransferDone{Id: id, FileNum: n}}})
}

func (f *fileSession) readDir(id int32, p string) {
	f.fs.mu.Lock()
	dir := f.fs.abs(p)
	var m *pb.Message
	if !f.fs.dirs[dir] {
		m = fileErr(id, "No such file or directory (os error 2)", -1)
	} else {
		m = response(&pb.FileResponse{Union: &pb.FileResponse_Dir{Dir: &pb.FileDirectory{Id: id, Path: dir, Entries: f.fs.children(dir)}}})
	}
	f.fs.mu.Unlock()
	f.p.send(m)
}

// handle runs with fs.mu held and returns the answers.
func (f *fileSession) handle(m *pb.Message) []*pb.Message {
	fs := f.fs
	switch u := m.Union.(type) {
	case *pb.Message_FileAction:
		switch a := u.FileAction.Union.(type) {
		case *pb.FileAction_ReadDir:
			dir := fs.abs(a.ReadDir.GetPath())
			if !fs.dirs[dir] {
				return []*pb.Message{fileErr(0, "No such file or directory (os error 2)", -1)}
			}
			return []*pb.Message{response(&pb.FileResponse{Union: &pb.FileResponse_Dir{Dir: &pb.FileDirectory{Path: dir, Entries: fs.children(dir)}}})}
		case *pb.FileAction_ReadEmptyDirs:
			root := fs.abs(a.ReadEmptyDirs.GetPath())
			var fds []*pb.FileDirectory
			for d := range fs.dirs {
				if (d == root || strings.HasPrefix(d, root+"/")) && len(fs.children(d)) == 0 {
					fds = append(fds, &pb.FileDirectory{Path: d})
				}
			}
			return []*pb.Message{response(&pb.FileResponse{Union: &pb.FileResponse_EmptyDirs{EmptyDirs: &pb.ReadEmptyDirsResponse{Path: root, EmptyDirs: fds}}})}
		case *pb.FileAction_Create:
			fs.mkdirAll(fs.abs(a.Create.GetPath()))
			return []*pb.Message{fileDone(a.Create.GetId(), 0)}
		case *pb.FileAction_Cancel:
			delete(f.reads, a.Cancel.GetId())
			delete(f.writes, a.Cancel.GetId())
		case *pb.FileAction_Send:
			return f.startRead(a.Send)
		case *pb.FileAction_Receive:
			r := a.Receive
			f.writes[r.GetId()] = &fsWrite{id: r.GetId(), path: fs.abs(r.GetPath()), files: r.GetFiles(), cur: -1}
		case *pb.FileAction_SendConfirm:
			if j := f.reads[a.SendConfirm.GetId()]; j != nil {
				return f.confirmRead(j, a.SendConfirm)
			}
		}
	case *pb.Message_FileResponse:
		switch r := u.FileResponse.Union.(type) {
		case *pb.FileResponse_Digest:
			return f.checkDigest(r.Digest)
		case *pb.FileResponse_Block:
			f.writeBlock(r.Block)
		case *pb.FileResponse_Done:
			if w := f.writes[r.Done.GetId()]; w != nil {
				f.commit(w)
				delete(f.writes, w.id)
				return []*pb.Message{fileDone(w.id, r.Done.GetFileNum())}
			}
		case *pb.FileResponse_Error:
			delete(f.writes, r.Error.GetId())
		}
	}
	return nil
}

func (f *fileSession) startRead(req *pb.FileTransferSendRequest) []*pb.Message {
	fs := f.fs
	id, p := req.GetId(), fs.abs(req.GetPath())
	var entries []*pb.FileEntry
	if file, ok := fs.files[p]; ok {
		entries = []*pb.FileEntry{{EntryType: pb.FileType_File, Size: uint64(len(file.data)), ModifiedTime: file.mtime}}
	} else if fs.dirs[p] {
		for fp, file := range fs.files {
			if strings.HasPrefix(fp, p+"/") {
				entries = append(entries, &pb.FileEntry{EntryType: pb.FileType_File, Name: fp[len(p)+1:], Size: uint64(len(file.data)), ModifiedTime: file.mtime})
			}
		}
		sort.Slice(entries, func(i, j int) bool { return entries[i].Name < entries[j].Name })
	} else {
		return []*pb.Message{fileErr(id, "Not exists", 0)}
	}
	j := &fsRead{id: id, path: p, entries: entries}
	f.reads[id] = j
	out := []*pb.Message{response(&pb.FileResponse{Union: &pb.FileResponse_Dir{Dir: &pb.FileDirectory{Id: id, Path: p, Entries: entries}}})}
	return append(out, f.advanceRead(j)...)
}

func (f *fileSession) readTarget(j *fsRead) fsFile {
	if name := j.entries[j.n].GetName(); name != "" {
		return f.fs.files[path.Join(j.path, name)]
	}
	return f.fs.files[j.path]
}

func (f *fileSession) advanceRead(j *fsRead) []*pb.Message {
	if j.n >= len(j.entries) {
		delete(f.reads, j.id)
		return []*pb.Message{fileDone(j.id, int32(j.n))}
	}
	file := f.readTarget(j)
	return []*pb.Message{response(&pb.FileResponse{Union: &pb.FileResponse_Digest{Digest: &pb.FileTransferDigest{
		Id: j.id, FileNum: int32(j.n), LastModified: file.mtime, FileSize: uint64(len(file.data)),
	}}})}
}

func (f *fileSession) confirmRead(j *fsRead, sc *pb.FileTransferSendConfirmRequest) []*pb.Message {
	if int(sc.GetFileNum()) != j.n {
		return nil
	}
	var out []*pb.Message
	if !sc.GetSkip() {
		data := f.readTarget(j).data[sc.GetOffsetBlk():]
		for len(data) > 0 {
			k := min(64<<10, len(data))
			out = append(out, f.block(j.id, j.n, data[:k]))
			data = data[k:]
		}
		out = append(out, f.block(j.id, j.n, nil))
	}
	j.n++
	return append(out, f.advanceRead(j)...)
}

func (f *fileSession) block(id int32, n int, data []byte) *pb.Message {
	b := &pb.FileTransferBlock{Id: id, FileNum: int32(n), Data: data}
	if z := f.enc.EncodeAll(data, nil); len(data) > 0 && len(z) < len(data) {
		b.Data, b.Compressed = z, true
	}
	return response(&pb.FileResponse{Union: &pb.FileResponse_Block{Block: b}})
}

func (w *fsWrite) target(n int) string {
	if name := w.files[n].GetName(); name != "" {
		return path.Join(w.path, name)
	}
	return w.path
}

func (f *fileSession) checkDigest(d *pb.FileTransferDigest) []*pb.Message {
	w := f.writes[d.GetId()]
	if w == nil || int(d.GetFileNum()) >= len(w.files) {
		return nil
	}
	if file, ok := f.fs.files[w.target(int(d.GetFileNum()))]; ok {
		return []*pb.Message{response(&pb.FileResponse{Union: &pb.FileResponse_Digest{Digest: &pb.FileTransferDigest{
			Id: w.id, FileNum: d.GetFileNum(), LastModified: file.mtime, FileSize: uint64(len(file.data)), IsUpload: true,
			IsIdentical: file.mtime == d.GetLastModified() && uint64(len(file.data)) == d.GetFileSize(),
		}}})}
	}
	return []*pb.Message{{Union: &pb.Message_FileAction{FileAction: &pb.FileAction{Union: &pb.FileAction_SendConfirm{
		SendConfirm: &pb.FileTransferSendConfirmRequest{Id: w.id, FileNum: d.GetFileNum(), Union: &pb.FileTransferSendConfirmRequest_OffsetBlk{}},
	}}}}}
}

func (f *fileSession) writeBlock(b *pb.FileTransferBlock) {
	w := f.writes[b.GetId()]
	if w == nil {
		return
	}
	if n := int(b.GetFileNum()); n != w.cur {
		f.commit(w)
		w.cur, w.buf = n, []byte{}
	}
	data := b.GetData()
	if b.GetCompressed() {
		data, _ = f.dec.DecodeAll(data, nil)
	}
	w.buf = append(w.buf, data...)
}

func (f *fileSession) commit(w *fsWrite) {
	if w.cur < 0 || w.buf == nil {
		return
	}
	f.fs.put(w.target(w.cur), w.buf, w.files[w.cur].GetModifiedTime())
	w.buf = nil
}
