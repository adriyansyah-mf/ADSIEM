package unpack

import (
	"bytes"
	"errors"
	"io"
	"strings"

	"github.com/bodgit/sevenzip"
	"github.com/nwaples/rardecode/v2"
)

// 7-Zip and RAR: the archives phishing mail attaches when ZIP is filtered.
// Read with pure-Go decoders (github.com/bodgit/sevenzip: LZMA, LZMA2, BCJ,
// deflate, bzip2...; github.com/nwaples/rardecode: RAR 1.5 to 5). Encrypted
// entries are not opened (no password): they are reported in the notes.
// Solid archives are read in order, so the limits bound the work.

func is7z(b []byte) bool {
	return len(b) >= 6 && bytes.Equal(b[:6], []byte{'7', 'z', 0xBC, 0xAF, 0x27, 0x1C})
}

func isRAR(b []byte) bool {
	return len(b) >= 7 && bytes.Equal(b[:6], []byte("Rar!\x1a\x07"))
}

func (s *state) sevenZip(prefix string, data []byte, depth int) {
	r, err := sevenzip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		if strings.Contains(strings.ToLower(err.Error()), "password") || strings.Contains(err.Error(), "encrypt") {
			s.note("7z: encrypted archive (file names hidden too)")
		} else {
			s.note("7z: %v", err)
		}
		return
	}
	for _, f := range r.File {
		if f.FileInfo().IsDir() || f.UncompressedSize == 0 {
			continue
		}
		if int64(f.UncompressedSize) > s.lim.EntrySize {
			s.note("%s: larger than %d bytes", f.Name, s.lim.EntrySize)
			continue
		}
		rc, err := f.Open()
		if err != nil {
			s.note("%s: %v", f.Name, err)
			continue
		}
		b, ok := s.readLimited(rc, f.Name, 0)
		rc.Close()
		if !ok {
			continue
		}
		if !s.add(prefix, f.Name, "7z", b, depth) {
			return
		}
	}
}

func (s *state) rar(prefix string, data []byte, depth int) {
	r, err := rardecode.NewReader(bytes.NewReader(data))
	if err != nil {
		s.note("rar: %v", err)
		return
	}
	for {
		h, err := r.Next()
		if err == io.EOF {
			return
		}
		if err != nil {
			if errors.Is(err, rardecode.ErrArchiveEncrypted) || errors.Is(err, rardecode.ErrArchivedFileEncrypted) ||
				errors.Is(err, rardecode.ErrBadPassword) {
				s.note("rar: encrypted")
			} else {
				s.note("rar: %v", err)
			}
			return
		}
		if h.IsDir || h.UnPackedSize == 0 {
			continue
		}
		if !h.UnKnownSize && h.UnPackedSize > s.lim.EntrySize {
			s.note("%s: larger than %d bytes", h.Name, s.lim.EntrySize)
			continue
		}
		b, ok := s.readLimited(r, h.Name, max(h.PackedSize, 1))
		if !ok {
			continue
		}
		if !s.add(prefix, h.Name, "rar", b, depth) {
			return
		}
	}
}
