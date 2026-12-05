package audit

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSealPrefixFastReopenAndFullVerify(t *testing.T) {
	dir := t.TempDir()
	walPath := filepath.Join(dir, "state.json.audit-wal")
	anchorPath := filepath.Join(dir, "state.json.audit-anchor")

	buildWAL(t, walPath, 500, "payload-data")
	w, err := OpenAnchoredWAL(walPath, anchorPath)
	if err != nil {
		t.Fatalf("OpenAnchoredWAL initial: %v", err)
	}
	origHead, origCount := w.Head()
	_ = w.Close()

	sealed, seg, err := SealPrefix(walPath, anchorPath, 50)
	if err != nil {
		t.Fatalf("SealPrefix: %v", err)
	}
	if !sealed || seg.StartSeq != 1 || seg.EndSeq != 450 {
		t.Fatalf("unexpected seal result: sealed=%v seg=%+v", sealed, seg)
	}

	// Reopening must recover exact same global head & count while only reading 50 tail records.
	w2, err := OpenAnchoredWAL(walPath, anchorPath)
	if err != nil {
		t.Fatalf("OpenAnchoredWAL after seal: %v", err)
	}
	head2, count2 := w2.Head()
	if head2 != origHead || count2 != origCount {
		t.Fatalf("head/count mismatch after seal: got (%d,%s), want (%d,%s)", count2, head2, origCount, origHead)
	}
	if err := w2.Append(ev("audit_00000501", "post.seal")); err != nil {
		t.Fatalf("Append after seal: %v", err)
	}
	_ = w2.Close()

	// Second seal appends a second contiguous segment seamlessly.
	sealed2, seg2, err := SealPrefix(walPath, anchorPath, 10)
	if err != nil {
		t.Fatalf("second SealPrefix: %v", err)
	}
	if !sealed2 || seg2.StartSeq != 451 || seg2.EndSeq != 491 {
		t.Fatalf("unexpected second seal: sealed=%v seg=%+v", sealed2, seg2)
	}

	fullRes, err := VerifyFullChain(walPath)
	if err != nil {
		t.Fatalf("VerifyFullChain: %v", err)
	}
	if fullRes.Count != 501 {
		t.Fatalf("expected 501 verified records, got %d", fullRes.Count)
	}

	// VerifyAnchoredFile (used by store & readiness checks) also succeeds.
	anchoredRes, err := VerifyAnchoredFile(walPath, anchorPath)
	if err != nil || anchoredRes.Count != 501 {
		t.Fatalf("VerifyAnchoredFile: res=%+v err=%v", anchoredRes, err)
	}

	// Tampering with a sealed historical segment is caught by VerifyFullChain.
	segPath := filepath.Join(dir, seg.File)
	_ = os.Chmod(segPath, 0o600)
	rawSeg, _ := os.ReadFile(segPath)
	_ = os.WriteFile(segPath, []byte(strings.Replace(string(rawSeg), "payload-data", "TAMPERED-SEG", 1)), 0o400)
	if _, err := VerifyFullChain(walPath); err == nil {
		t.Fatal("VerifyFullChain must detect tampering in a sealed historical segment")
	}
}
