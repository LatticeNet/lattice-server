package server

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/LatticeNet/lattice-sdk/model"
)

func TestReservedKVBucketsCannotBePublished(t *testing.T) {
	_, handler, st := newDDNSServer(t)
	cookies, csrf := loginSession(t, handler)
	post := func(path, body string) (int, string) {
		t.Helper()
		res := doJSON(t, handler, http.MethodPost, path, body, cookies, csrf)
		defer res.Body.Close()
		raw, _ := io.ReadAll(res.Body)
		return res.StatusCode, string(raw)
	}
	for _, bucket := range []string{pluginTaskScheduleKVBucket, vpnCoreKVBucket, "vpn_user_secrets"} {
		if code, raw := post("/api/storage/buckets?kind=kv", `{"name":"`+bucket+`"}`); code != http.StatusForbidden {
			t.Errorf("bucket %s: %d %s", bucket, code, raw)
		}
		if _, ok := st.StorageBucket(model.StorageKindKV, bucket); ok {
			t.Errorf("bucket %s was made", bucket)
		}
		// One that is in the store already gets no binding and is not served.
		if err := st.UpsertStorageBucket(model.StorageBucket{ID: "b-" + bucket, Kind: model.StorageKindKV, Name: bucket}); err != nil {
			t.Fatal(err)
		}
		if code, raw := post("/api/storage/bindings?kind=kv", `{"bucket":"`+bucket+`","hostname":"kv.example.net"}`); code != http.StatusForbidden {
			t.Errorf("binding for %s: %d %s", bucket, code, raw)
		}
		if err := st.UpsertStorageBinding(model.StorageBinding{ID: "bind", Kind: model.StorageKindKV, Bucket: bucket, Hostname: "kv.example.com", Enabled: true}); err != nil {
			t.Fatal(err)
		}
		access, plain, err := newStorageAccessToken(model.StorageKindKV, "t", model.StorageAccessWrite, []string{bucket})
		if err != nil {
			t.Fatal(err)
		}
		if err := st.UpsertStorageAccessToken(access); err != nil {
			t.Fatal(err)
		}
		for _, method := range []string{http.MethodGet, http.MethodPost} {
			req := httptest.NewRequest(method, "/key", strings.NewReader("value"))
			req.Host = "kv.example.com"
			req.Header.Set("Authorization", "Bearer "+plain)
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, req)
			if rec.Code != http.StatusNotFound || strings.Contains(rec.Body.String(), "kv key") {
				t.Errorf("%s through a binding of %s: %d %s", method, bucket, rec.Code, rec.Body)
			}
		}
		if len(st.KV(bucket)) != 0 {
			t.Errorf("%s was written through a binding", bucket)
		}
	}
	if code, raw := post("/api/storage/buckets?kind=kv", `{"name":"open"}`); code != http.StatusOK {
		t.Errorf("an ordinary bucket: %d %s", code, raw)
	}
	if code, raw := post("/api/storage/bindings?kind=kv", `{"bucket":"open","hostname":"open.example.com"}`); code != http.StatusOK {
		t.Errorf("an ordinary binding: %d %s", code, raw)
	}
}
