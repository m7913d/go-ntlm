package ntlm

import (
	"testing"
)

// flags combines negotiate flags.
func flags(fs ...NegotiateFlag) NegotiateFlags {
	var result NegotiateFlags
	for _, f := range fs {
		result = f.Set(result)
	}
	return result
}

// A client asking for signing and sealing, like Windows and the Windows App.
var typicalClientFlags = flags(
	NTLMSSP_NEGOTIATE_UNICODE,
	NTLM_NEGOTIATE_OEM,
	NTLMSSP_REQUEST_TARGET,
	NTLMSSP_NEGOTIATE_SIGN,
	NTLMSSP_NEGOTIATE_SEAL,
	NTLMSSP_NEGOTIATE_LM_KEY,
	NTLMSSP_NEGOTIATE_NTLM,
	NTLMSSP_NEGOTIATE_ALWAYS_SIGN,
	NTLMSSP_NEGOTIATE_EXTENDED_SESSIONSECURITY,
	NTLMSSP_NEGOTIATE_VERSION,
	NTLMSSP_NEGOTIATE_128,
	NTLMSSP_NEGOTIATE_KEY_EXCH,
	NTLMSSP_NEGOTIATE_56,
)

// The CHALLENGE flags a Windows server returns to that client.
var windowsServerFlags = flags(
	NTLMSSP_NEGOTIATE_UNICODE,
	NTLMSSP_REQUEST_TARGET,
	NTLMSSP_NEGOTIATE_SIGN,
	NTLMSSP_NEGOTIATE_SEAL,
	NTLMSSP_NEGOTIATE_NTLM,
	NTLMSSP_NEGOTIATE_ALWAYS_SIGN,
	NTLMSSP_TARGET_TYPE_SERVER,
	NTLMSSP_NEGOTIATE_EXTENDED_SESSIONSECURITY,
	NTLMSSP_NEGOTIATE_TARGET_INFO,
	NTLMSSP_NEGOTIATE_VERSION,
	NTLMSSP_NEGOTIATE_128,
	NTLMSSP_NEGOTIATE_KEY_EXCH,
	NTLMSSP_NEGOTIATE_56,
)

func TestChallengeFlags(t *testing.T) {
	cases := []struct {
		name   string
		client NegotiateFlags
		want   NegotiateFlags
	}{
		{"typical client", typicalClientFlags, windowsServerFlags},
		{"without SEAL",
			NTLMSSP_NEGOTIATE_SEAL.Unset(typicalClientFlags),
			NTLMSSP_NEGOTIATE_SEAL.Unset(windowsServerFlags)},
		{"OEM only",
			flags(NTLM_NEGOTIATE_OEM, NTLMSSP_NEGOTIATE_NTLM),
			flags(NTLM_NEGOTIATE_OEM, NTLMSSP_NEGOTIATE_NTLM, NTLMSSP_NEGOTIATE_TARGET_INFO, NTLMSSP_TARGET_TYPE_SERVER)},
		{"asks for DATAGRAM and IDENTIFY",
			flags(NTLMSSP_NEGOTIATE_UNICODE, NTLMSSP_NEGOTIATE_NTLM, NTLMSSP_NEGOTIATE_DATAGRAM, NTLMSSP_NEGOTIATE_IDENTIFY),
			flags(NTLMSSP_NEGOTIATE_UNICODE, NTLMSSP_NEGOTIATE_NTLM, NTLMSSP_NEGOTIATE_TARGET_INFO, NTLMSSP_TARGET_TYPE_SERVER)},
	}
	for _, c := range cases {
		if got := challengeFlags(c.client); got != c.want {
			t.Errorf("%s: challengeFlags =\n%s\nwant:\n%s", c.name, got, c.want)
		}
	}
}

// newConnectionOrientedServer returns a connection-oriented NTLMv2 server
// session that knows the user and has its computer and domain names set.
func newConnectionOrientedServer(t *testing.T) *V2ServerSession {
	s, err := CreateServerSession(Version2, ConnectionOrientedMode)
	if err != nil {
		t.Fatal(err)
	}
	s.SetUserInfo("User", "Password", "Domain")
	s.SetComputerName("SERVER")
	s.SetDomainName("WORKGROUP")
	s.SetDnsComputerName("server.example.com")
	s.SetDnsDomainName("example.com")
	return s.(*V2ServerSession)
}

func TestGenerateChallengeConnectionOriented(t *testing.T) {
	client := new(V2ClientSession)
	client.SetUserInfo("User", "Password", "Domain")
	server := newConnectionOrientedServer(t)

	negotiate, _ := client.GenerateNegotiateMessage()
	negotiate.NegotiateFlags = typicalClientFlags
	server.ProcessNegotiateMessage(negotiate)
	challenge, err := server.GenerateChallengeMessage()
	if err != nil {
		t.Fatalf("Could not generate challenge message: %s", err)
	}

	// Parse what goes over the wire.
	parsed, err := ParseChallengeMessage(challenge.Bytes())
	if err != nil {
		t.Fatalf("Could not parse challenge message: %s", err)
	}
	if parsed.NegotiateFlags != windowsServerFlags {
		t.Errorf("challenge flags =\n%s\nwant:\n%s", parsed.NegotiateFlags, windowsServerFlags)
	}
	if got := parsed.TargetName.String(); got != "SERVER" {
		t.Errorf("TargetName = %q, want %q", got, "SERVER")
	}
	for id, want := range map[AvPairType]string{
		MsvAvNbComputerName:  "SERVER",
		MsvAvNbDomainName:    "WORKGROUP",
		MsvAvDnsComputerName: "server.example.com",
		MsvAvDnsDomainName:   "example.com",
	} {
		if got := parsed.TargetInfo.StringValue(id); got != want {
			t.Errorf("AV pair %d = %q, want %q", id, got, want)
		}
	}
	if parsed.TargetInfo.Find(MsvAvDnsTreeName) != nil {
		t.Errorf("an unset DnsTreeName must be left out of TargetInfo")
	}

	// The exchange still authenticates.
	client.ProcessChallengeMessage(parsed)
	authenticate, err := client.GenerateAuthenticateMessage()
	if err != nil {
		t.Fatalf("Could not generate authenticate message: %s", err)
	}
	authenticateIn, err := ParseAuthenticateMessage(authenticate.Bytes(), 2)
	if err != nil {
		t.Fatalf("Could not parse authenticate message: %s", err)
	}
	if err := server.ProcessAuthenticateMessage(authenticateIn); err != nil {
		t.Errorf("Failed to authenticate: %s", err)
	}
}

// Without UNICODE the TargetName is sent as OEM bytes.
func TestGenerateChallengeOemTargetName(t *testing.T) {
	server := newConnectionOrientedServer(t)
	server.ProcessNegotiateMessage(&NegotiateMessage{NegotiateFlags: flags(NTLM_NEGOTIATE_OEM, NTLMSSP_REQUEST_TARGET, NTLMSSP_NEGOTIATE_NTLM)})
	challenge, _ := server.GenerateChallengeMessage()
	if got := string(challenge.TargetName.Payload); got != "SERVER" {
		t.Errorf("OEM TargetName = %q, want %q", got, "SERVER")
	}
}

// Without a NEGOTIATE message to answer, the previous fixed flags are kept.
func TestGenerateChallengeConnectionlessUnchanged(t *testing.T) {
	server := new(V2ServerSession)
	server.SetComputerName("SERVER")
	challenge, _ := server.GenerateChallengeMessage()
	if challenge.NegotiateFlags != defaultChallengeFlags() {
		t.Errorf("connectionless flags =\n%s\nwant:\n%s", challenge.NegotiateFlags, defaultChallengeFlags())
	}
	if challenge.TargetName.Len != 0 {
		t.Errorf("connectionless TargetName should stay empty")
	}
}
