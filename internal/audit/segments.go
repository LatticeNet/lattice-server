package audit

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"
)

const segmentManifestVersion = 1

// SegmentRecord describes one sealed, immutable historical prefix segment of an
// audit WAL chain. Every sealed segment links continuously from PrevHash to
// EndHash across StartSeq..EndSeq, and FileSHA256 pins the exact bytes on disk.
type SegmentRecord struct {
	File       string    `json:"file"`
	StartSeq   int       `json:"start_seq"`
	EndSeq     int       `json:"end_seq"`
	PrevHash   string    `json:"prev_hash"`
	EndHash    string    `json:"end_hash"`
	FileSHA256 string    `json:"file_sha256"`
	Bytes      int64     `json:"bytes"`
	SealedAt   time.Time `json:"sealed_at"`
}

// SegmentManifest lists all sealed prefix segments preceding the active tail
// file `<walPath>`. When absent, the active WAL starts at Seq 1 / genesisHash.
type SegmentManifest struct {
	Version   int             `json:"version"`
	Segments  []SegmentRecord `json:"segments"`
	UpdatedAt time.Time       `json:"updated_at"`
}

// SegmentsManifestPath returns the sidecar manifest path for a WAL path.
func SegmentsManifestPath(walPath string) string {
	return walPath + ".segments.json"
}

// ReadSegmentManifest loads and validates the sealed segment manifest if one
// exists alongside walPath. If none exists, BaseCount=0 and BaseHead=genesisHash.
func ReadSegmentManifest(walPath string) (manifest SegmentManifest, baseCount int, baseHead string, err error) {
	mpath := SegmentsManifestPath(walPath)
	raw, readErr := os.ReadFile(mpath) // #nosec G304 -- derived directly from configured walPath
	if errors.Is(readErr, os.ErrNotExist) {
		return SegmentManifest{Version: segmentManifestVersion}, 0, genesisHash, nil
	}
	if readErr != nil {
		return SegmentManifest{}, 0, "", fmt.Errorf("read segment manifest: %w", readErr)
	}
	if err := json.Unmarshal(raw, &manifest); err != nil {
		return SegmentManifest{}, 0, "", fmt.Errorf("parse segment manifest: %w", err)
	}
	if manifest.Version != segmentManifestVersion {
		return SegmentManifest{}, 0, "", fmt.Errorf("unsupported segment manifest version %d", manifest.Version)
	}
	dir := filepath.Dir(walPath)
	expectedStart := 1
	expectedPrev := genesisHash
	for i, seg := range manifest.Segments {
		if seg.File == "" || filepath.Base(seg.File) != seg.File {
			return SegmentManifest{}, 0, "", fmt.Errorf("segment %d: invalid file name %q", i, seg.File)
		}
		if seg.StartSeq != expectedStart || seg.EndSeq < seg.StartSeq {
			return SegmentManifest{}, 0, "", fmt.Errorf("segment %d: non-contiguous range %d..%d (expected start %d)", i, seg.StartSeq, seg.EndSeq, expectedStart)
		}
		if seg.PrevHash != expectedPrev || seg.EndHash == "" {
			return SegmentManifest{}, 0, "", fmt.Errorf("segment %d: broken prev/end hash link", i)
		}
		segPath := filepath.Join(dir, seg.File)
		info, statErr := os.Stat(segPath)
		if statErr != nil {
			return SegmentManifest{}, 0, "", fmt.Errorf("segment %d (%s) missing: %w", i, seg.File, statErr)
		}
		if seg.Bytes > 0 && info.Size() != seg.Bytes {
			return SegmentManifest{}, 0, "", fmt.Errorf("segment %d (%s) size mismatch: got %d, want %d", i, seg.File, info.Size(), seg.Bytes)
		}
		expectedStart = seg.EndSeq + 1
		expectedPrev = seg.EndHash
	}
	return manifest, expectedStart - 1, expectedPrev, nil
}

// VerifyFullChain walks every sealed segment's SHA-256 and every record in both
// the sealed segments and the active tail up to tailLimit (-1 for full file).
func VerifyFullChain(walPath string) (Result, error) {
	manifest, _, _, err := ReadSegmentManifest(walPath)
	if err != nil {
		return Result{}, err
	}
	dir := filepath.Dir(walPath)
	prev := genesisHash
	count := 0
	for _, seg := range manifest.Segments {
		segPath := filepath.Join(dir, seg.File)
		sum, err := fileSHA256(segPath)
		if err != nil {
			return Result{}, err
		}
		if seg.FileSHA256 != "" && sum != seg.FileSHA256 {
			return Result{}, fmt.Errorf("segment %s sha256 mismatch: got %s, want %s", seg.File, sum, seg.FileSHA256)
		}
		f, err := os.Open(segPath) // #nosec G304 -- validated basename inside dir
		if err != nil {
			return Result{}, err
		}
		res, verr := verifyFrom(f, count, prev)
		_ = f.Close()
		if verr != nil {
			return Result{}, fmt.Errorf("segment %s: %w", seg.File, verr)
		}
		if res.Count != seg.EndSeq || res.Head != seg.EndHash {
			return Result{}, fmt.Errorf("segment %s head mismatch: got (%d,%s), want (%d,%s)", seg.File, res.Count, res.Head, seg.EndSeq, seg.EndHash)
		}
		count = res.Count
		prev = res.Head
	}
	f, err := os.Open(walPath) // #nosec G304 -- server configured WAL path
	if errors.Is(err, os.ErrNotExist) {
		return Result{Count: count, Head: prev}, nil
	}
	if err != nil {
		return Result{}, err
	}
	defer f.Close()
	return verifyFrom(f, count, prev)
}

// SealPrefix archives all records except the newest keepTail records from a
// stopped WAL into an immutable segment file (`0400`) and updates
// `<walPath>.segments.json` atomically. If the active tail already has
// <= keepTail records, SealPrefix is a no-op and returns sealed=false.
func SealPrefix(walPath, anchorPath string, keepTail int) (sealed bool, seg SegmentRecord, err error) {
	if keepTail < 0 {
		return false, SegmentRecord{}, errors.New("keepTail must be >= 0")
	}
	manifest, baseCount, baseHead, err := ReadSegmentManifest(walPath)
	if err != nil {
		return false, SegmentRecord{}, err
	}
	res, _, err := verifyAndIndexWALPathFrom(walPath, baseCount, baseHead)
	if err != nil {
		return false, SegmentRecord{}, fmt.Errorf("verify active wal before seal: %w", err)
	}
	if anchorPath != "" {
		anchor, ok, err := readAnchor(anchorPath)
		if err != nil {
			return false, SegmentRecord{}, err
		}
		if ok && !anchorMatchesResult(anchor, res) {
			return false, SegmentRecord{}, anchorMismatchError(anchor, res)
		}
	}
	activeRecords := res.Count - baseCount
	if activeRecords <= keepTail {
		return false, SegmentRecord{}, nil
	}
	sealCount := activeRecords - keepTail
	sealEndSeq := baseCount + sealCount

	src, err := os.Open(walPath) // #nosec G304 -- configured WAL path
	if err != nil {
		return false, SegmentRecord{}, err
	}
	defer src.Close()

	dir := filepath.Dir(walPath)
	baseName := filepath.Base(walPath)
	segFile := fmt.Sprintf("%s.seg.%09d-%09d", baseName, baseCount+1, sealEndSeq)
	segPath := filepath.Join(dir, segFile)
	segTmp := segPath + ".tmp"
	tailTmp := walPath + ".tail.tmp"

	segOut, err := os.OpenFile(segTmp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600) // #nosec G304 -- deterministic sibling path
	if err != nil {
		return false, SegmentRecord{}, err
	}
	tailOut, err := os.OpenFile(tailTmp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600) // #nosec G304 -- deterministic sibling path
	if err != nil {
		_ = segOut.Close()
		_ = os.Remove(segTmp)
		return false, SegmentRecord{}, err
	}

	segHasher := sha256.New()
	segWriter := bufio.NewWriterSize(io.MultiWriter(segOut, segHasher), 256*1024)
	tailWriter := bufio.NewWriterSize(tailOut, 256*1024)

	sc := bufio.NewScanner(src)
	sc.Buffer(make([]byte, 0, 256*1024), 16*1024*1024)
	seq := baseCount
	var segEndHash string
	var segBytes int64
	for sc.Scan() {
		line := sc.Bytes()
		if len(line) == 0 {
			continue
		}
		seq++
		if seq <= sealEndSeq {
			if seq == sealEndSeq {
				var rec Entry
				if err := json.Unmarshal(line, &rec); err != nil {
					_ = segOut.Close()
					_ = tailOut.Close()
					return false, SegmentRecord{}, err
				}
				segEndHash = rec.Hash
			}
			n, werr := segWriter.Write(line)
			if werr == nil {
				_, werr = segWriter.Write([]byte{'\n'})
			}
			if werr != nil {
				_ = segOut.Close()
				_ = tailOut.Close()
				return false, SegmentRecord{}, werr
			}
			segBytes += int64(n + 1)
		} else {
			if _, werr := tailWriter.Write(line); werr != nil {
				_ = segOut.Close()
				_ = tailOut.Close()
				return false, SegmentRecord{}, werr
			}
			if _, werr := tailWriter.Write([]byte{'\n'}); werr != nil {
				_ = segOut.Close()
				_ = tailOut.Close()
				return false, SegmentRecord{}, werr
			}
		}
	}
	if err := sc.Err(); err != nil {
		_ = segOut.Close()
		_ = tailOut.Close()
		return false, SegmentRecord{}, err
	}
	if err := errors.Join(segWriter.Flush(), segOut.Sync(), segOut.Chmod(0o400), segOut.Close()); err != nil {
		_ = tailOut.Close()
		return false, SegmentRecord{}, err
	}
	if err := errors.Join(tailWriter.Flush(), tailOut.Sync(), tailOut.Close()); err != nil {
		return false, SegmentRecord{}, err
	}
	if err := os.Rename(segTmp, segPath); err != nil {
		return false, SegmentRecord{}, err
	}

	seg = SegmentRecord{
		File:       segFile,
		StartSeq:   baseCount + 1,
		EndSeq:     sealEndSeq,
		PrevHash:   baseHead,
		EndHash:    segEndHash,
		FileSHA256: hex.EncodeToString(segHasher.Sum(nil)),
		Bytes:      segBytes,
		SealedAt:   time.Now().UTC(),
	}
	manifest.Version = segmentManifestVersion
	manifest.Segments = append(manifest.Segments, seg)
	manifest.UpdatedAt = seg.SealedAt
	mRaw, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		return false, SegmentRecord{}, err
	}
	mRaw = append(mRaw, '\n')
	mPath := SegmentsManifestPath(walPath)
	mTmp := mPath + ".tmp"
	if err := writeSyncedFile(mTmp, mRaw, 0o600); err != nil {
		return false, SegmentRecord{}, err
	}
	// Rename manifest and tail into place and fsync directory.
	if err := os.Rename(mTmp, mPath); err != nil {
		return false, SegmentRecord{}, err
	}
	if err := os.Rename(tailTmp, walPath); err != nil {
		return false, SegmentRecord{}, err
	}
	if err := syncDir(dir); err != nil {
		return false, SegmentRecord{}, err
	}
	return true, seg, nil
}

func fileSHA256(path string) (string, error) {
	f, err := os.Open(path) // #nosec G304 -- validated internal segment path
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}
