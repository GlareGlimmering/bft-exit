package main

import (
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
)

func TestLabFixture(t *testing.T) {
	dir := os.Getenv("BFT_FIXTURE")
	if dir == "" {
		t.Skip()
	}
	p := panel{public: "demo", config: configuration{Port: 51820, Peers: []peer{{Name: "Example", Key: "example-key", Sources: "192.168.50.1/32", Address: "10.77.0.2"}}}}
	for _, tab := range []string{"ordinary", "wireguard"} {
		data := p.page("test", tab, "")
		w := httptest.NewRecorder()
		p.render(w, httptest.NewRequest("GET", "/?lang=en", nil), 200, data)
		if err := os.WriteFile(filepath.Join(dir, tab+".html"), w.Body.Bytes(), 0600); err != nil {
			t.Fatal(err)
		}
	}
}
