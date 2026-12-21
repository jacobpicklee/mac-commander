package inventory

import "testing"

const netstatSample = `Active Internet connections (including servers)
Proto Recv-Q Send-Q  Local Address          Foreign Address        (state)          rxbytes      txbytes  rhiwat  shiwat        process:pid   state    options  gencnt    flags   flags1 usscnt rtncnt fltrs
tcp4       0      0  127.0.0.1.13469        *.*                    LISTEN                 0            0  131072  131072        StudioMCP:13752  00100 00000006 000000000000b536 00000001 00000800      1      0 000000
tcp4       0      0  100.84.250.80.8100     *.*                    LISTEN                 0            0  131072  131072 io.tailscale.ipn:1049   00180 00000006 0000000000006fd3 00000000 00000800      1      0 000000
tcp6       0      0  *.7000                 *.*                    LISTEN                 0            0  131072  131072 AirPlay Receiver:3246   00100 00000006 000000000000b536 00000001 00000800      1      0 000000
tcp4       0      0  192.168.1.2.50464      1.2.3.4.443            ESTABLISHED        10894            0  131072  131072        Foo:12  00100 00000006 000000000000b536 00000001 00000800      1      0 000000
`

func TestParseNetstat(t *testing.T) {
	ls := parseNetstat(netstatSample)
	if len(ls) != 3 {
		t.Fatalf("%+v", ls)
	}
	if ls[0].Port != 13469 || ls[0].Name != "StudioMCP" || ls[0].PID != 13752 || ls[0].Scope != "loopback" {
		t.Fatalf("%+v", ls[0])
	}
	if ls[1].Scope != "tailnet" || ls[1].Name != "io.tailscale.ipn" {
		t.Fatalf("%+v", ls[1])
	}
	if ls[2].Name != "AirPlay Receiver" || ls[2].Scope != "any" || ls[2].Port != 7000 {
		t.Fatalf("%+v", ls[2])
	}
}

func TestParseLsof(t *testing.T) {
	ls := parseLsof(`COMMAND     PID         USER   FD   TYPE             DEVICE SIZE/OFF NODE NAME
rapportd    958 jacobpicklee   17u  IPv4   0x868e03600a5f90      0t0  TCP *:49229 (LISTEN)
node       3241 jacobpicklee    7u  IPv6 0x1053fefc25395e96      0t0  TCP [::1]:3001 (LISTEN)
`)
	if len(ls) != 2 || ls[0].Port != 49229 || ls[0].Scope != "any" || ls[1].Scope != "loopback" || ls[1].PID != 3241 {
		t.Fatalf("%+v", ls)
	}
}
