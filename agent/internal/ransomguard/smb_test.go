package ransomguard

import (
	"errors"
	"strings"
	"testing"
)

type fakeSMB struct {
	files   []openFile
	sess    []smbSession
	dropped []string
	err     error
}

func (f *fakeSMB) openFiles() ([]openFile, error)  { return f.files, f.err }
func (f *fakeSMB) sessions() ([]smbSession, error) { return f.sess, nil }
func (f *fakeSMB) dropSession(client, user string) error {
	f.dropped = append(f.dropped, client+"|"+user)
	return nil
}

func TestStopRemoteDropsTheWritersSessionAndBlocksIt(t *testing.T) {
	api := &fakeSMB{
		files: []openFile{
			{Path: `D:\Shares\Finance\q3.xlsx.locked`, User: `CORP\mallory`},
			{Path: `D:\Shares\HR\list.docx`, User: `CORP\alice`},
		},
		sess: []smbSession{
			{Client: `\10.0.0.66`, User: "mallory"},
			{Client: `\10.0.0.20`, User: "alice"},
			{Client: `\WS-77`, User: "mallory"},
		},
	}
	var blocked []string
	desc, err := stopRemote(api, func(ip string) error { blocked = append(blocked, ip); return nil },
		[]string{`d:\shares\finance\Q3.XLSX.locked`})
	if err != nil {
		t.Fatal(err)
	}
	if len(api.dropped) != 2 || api.dropped[0] != `\10.0.0.66|mallory` || api.dropped[1] != `\WS-77|mallory` {
		t.Fatalf("dropped %v", api.dropped)
	}
	if len(blocked) != 1 || blocked[0] != "10.0.0.66" {
		t.Fatalf("blocked %v", blocked)
	}
	for _, want := range []string{"users=mallory", "clients=10.0.0.66,WS-77", "blocked=10.0.0.66"} {
		if !strings.Contains(desc, want) {
			t.Fatalf("desc %q lacks %q", desc, want)
		}
	}
}

func TestStopRemoteMatchesTheFolderWhenTheFileIsClosed(t *testing.T) {
	// the encrypted file was closed already; the writer still holds another in the folder
	api := &fakeSMB{
		files: []openFile{{Path: `D:\Shares\Finance\next.xlsx`, User: "mallory"}},
		sess:  []smbSession{{Client: `\10.0.0.66`, User: "mallory"}},
	}
	if _, err := stopRemote(api, nil, []string{`D:\Shares\Finance\q3.xlsx.locked`}); err != nil {
		t.Fatal(err)
	}
	if len(api.dropped) != 1 {
		t.Fatalf("dropped %v", api.dropped)
	}
}

func TestStopRemoteWithoutAMatchDoesNothing(t *testing.T) {
	api := &fakeSMB{files: []openFile{{Path: `D:\Other\a.txt`, User: "bob"}},
		sess: []smbSession{{Client: `\10.0.0.5`, User: "bob"}}}
	if _, err := stopRemote(api, nil, []string{`D:\Shares\Finance\q3.xlsx`}); !errors.Is(err, errNoRemoteWriter) {
		t.Fatalf("err = %v", err)
	}
	if len(api.dropped) != 0 {
		t.Fatalf("dropped %v", api.dropped)
	}
	api.err = errors.New("access denied")
	if _, err := stopRemote(api, nil, []string{`D:\x`}); err == nil {
		t.Fatal("an enumeration error must be returned")
	}
}

func TestRespondStopsRemoteWritersForSystem(t *testing.T) {
	var push []string
	g := New(Options{Push: func(_, l string) { push = append(push, l) }, Kill: true,
		StopRemote: func(paths []string) (string, error) {
			return "users=mallory clients=10.0.0.66 blocked=10.0.0.66", nil
		}})
	g.SetRuntime(Runtime{Kill: true})
	d := detection{kind: "bulk_modify", confirmed: true, pid: 4, image: "System", sample: `D:\Shares\a.locked`}
	g.act(d)
	if len(push) != 1 || !strings.Contains(push[0], "response=remote_stopped") ||
		!strings.Contains(push[0], `Remote="users=mallory clients=10.0.0.66 blocked=10.0.0.66"`) {
		t.Fatalf("lines %q", push)
	}
}
