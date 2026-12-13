//Copyright 2013 Thomson Reuters Global Resources. BSD License please see License file for more information

package ntlm

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"strings"
	"testing"
	"time"
)

func checkV2Value(t *testing.T, name string, value []byte, expected string, err error) {
	if err != nil {
		t.Errorf("NTLMv2 %s received error: %s", name, err)
	} else {
		expectedBytes, _ := hex.DecodeString(expected)
		if !bytes.Equal(expectedBytes, value) {
			t.Errorf("NTLMv2 %s is not correct got %s expected %s", name, hex.EncodeToString(value), expected)
		}
	}
}

func TestNTOWFv2(t *testing.T) {
	result := ntowfv2("User", "Password", "Domain")
	// Sample value from 4.2.4.1.1 in MS-NLMP
	expected, _ := hex.DecodeString("0c868a403bfd7a93a3001ef22ef02e3f")
	if !bytes.Equal(result, expected) {
		t.Errorf("NTOWFv2 is not correct got %s expected %s", hex.EncodeToString(result), "0c868a403bfd7a93a3001ef22ef02e3f")
	}
}

func TestNTLMv2(t *testing.T) {
	flags := NegotiateFlags(0)
	flags = NTLMSSP_NEGOTIATE_KEY_EXCH.Set(flags)
	flags = NTLMSSP_NEGOTIATE_56.Set(flags)
	flags = NTLMSSP_NEGOTIATE_128.Set(flags)
	flags = NTLMSSP_NEGOTIATE_VERSION.Set(flags)
	flags = NTLMSSP_NEGOTIATE_TARGET_INFO.Set(flags)
	flags = NTLMSSP_NEGOTIATE_EXTENDED_SESSIONSECURITY.Set(flags)
	flags = NTLMSSP_TARGET_TYPE_SERVER.Set(flags)
	flags = NTLMSSP_NEGOTIATE_ALWAYS_SIGN.Set(flags)
	flags = NTLMSSP_NEGOTIATE_NTLM.Set(flags)
	flags = NTLMSSP_NEGOTIATE_SEAL.Set(flags)
	flags = NTLMSSP_NEGOTIATE_SIGN.Set(flags)
	flags = NTLM_NEGOTIATE_OEM.Set(flags)
	flags = NTLMSSP_NEGOTIATE_UNICODE.Set(flags)

	//	n := new(V2Session)
	//	n.SetUserInfo("User","Password","Domain")
	//	n.NegotiateFlags = flags
	//	n.responseKeyNT, _ = hex.DecodeString("0c868a403bfd7a93a3001ef22ef02e3f")
	//	n.responseKeyLM = n.responseKeyNT
	//	n.clientChallenge, _ = hex.DecodeString("aaaaaaaaaaaaaaaa")
	//	n.serverChallenge, _ = hex.DecodeString("0123456789abcdef")

	// Encrypted Random Session key
	//c5 da d2 54 4f c9 79 90 94 ce 1c e9 0b c9 d0 3e

	// Challenge message
	client := new(V2ClientSession)
	client.SetUserInfo("User", "Password", "Domain")

	challengeMessageBytes, _ := hex.DecodeString("4e544c4d53535000020000000c000c003800000033828ae20123456789abcdef00000000000000002400240044000000060070170000000f53006500720076006500720002000c0044006f006d00610069006e0001000c0053006500720076006500720000000000")
	challengeMessage, err := ParseChallengeMessage(challengeMessageBytes)
	if err == nil {
		challengeMessage.String()
	} else {
		t.Errorf("Could not parse challenge message: %s", err)
	}

	err = client.ProcessChallengeMessage(challengeMessage)
	if err != nil {
		t.Errorf("Could not process challenge message: %s", err)
	}

	server := new(V2ServerSession)
	server.SetUserInfo("User", "Password", "Domain")
	server.serverChallenge = challengeMessage.ServerChallenge

	// Authenticate message
	r := strings.NewReplacer("\n", "", "\t", "", " ", "")
	authenticateMessageBytes, _ := hex.DecodeString(r.Replace(`
		4e544c4d535350000300000018001800
		6c00000054005400840000000c000c00
		48000000080008005400000010001000
		5c00000010001000d8000000358288e2
		0501280a0000000f44006f006d006100
		69006e00550073006500720043004f00
		4d005000550054004500520086c35097
		ac9cec102554764a57cccc19aaaaaaaa
		aaaaaaaa68cd0ab851e51c96aabc927b
		ebef6a1c010100000000000000000000
		00000000aaaaaaaaaaaaaaaa00000000
		02000c0044006f006d00610069006e00
		01000c00530065007200760065007200
		0000000000000000c5dad2544fc97990
		94ce1ce90bc9d03e`))

	authenticateMessage, err := ParseAuthenticateMessage(authenticateMessageBytes, 2)
	if err == nil {
		authenticateMessage.String()
	} else {
		t.Errorf("Could not parse authenticate message: %s", err)
	}

	err = server.ProcessAuthenticateMessage(authenticateMessage)
	if err != nil {
		t.Errorf("Could not process authenticate message: %s", err)
	}

	checkV2Value(t, "SessionBaseKey", server.sessionBaseKey, "8de40ccadbc14a82f15cb0ad0de95ca3", nil)
	checkV2Value(t, "NTChallengeResponse", server.ntChallengeResponse[0:16], "68cd0ab851e51c96aabc927bebef6a1c", nil)
	checkV2Value(t, "LMChallengeResponse", server.lmChallengeResponse, "86c35097ac9cec102554764a57cccc19aaaaaaaaaaaaaaaa", nil)

	checkV2Value(t, "client seal key", server.ClientSealingKey, "59f600973cc4960a25480a7c196e4c58", nil)
	checkV2Value(t, "client signing key", server.ClientSigningKey, "4788dc861b4782f35d43fd98fe1a2d39", nil)

	// Have the server generate an initial challenge message
	challenge, err := server.GenerateChallengeMessage()
	challenge.String()

	// Have the client process this server challenge message
	client = new(V2ClientSession)
	client.SetUserInfo("User", "Password", "Domain")
	err = client.ProcessChallengeMessage(challenge)
	if err != nil {
		t.Errorf("Could not process server generated challenge message: %s", err)
	}
	// TODO: we should be able to use the ntlm library end to end to make sure
	// that Mac, VerifyMac

	// // the client should be able to verify the server's mac
	// sig := "<NTLM><foo><bar>"
	// mac, err := server.Mac([]byte(sig), 100)
	// if err != nil {
	// 	t.Errorf("Could not generate a mac for %s", sig)
	// }
	// matches, err := client.VerifyMac([]byte(sig), mac, 100)
	// if err != nil {
	// 	t.Errorf("Could not verify mac for %s (mac = %v)", sig, mac)
	// }
	// if !matches {
	// 	t.Errorf("Server's Mac couldn't be verified by client")
	// }

	// mac, err = client.Mac([]byte(sig), 100)
	// if err != nil {
	// 	t.Errorf("Could not generate a mac for %s", sig)
	// }
	// matches, err = server.VerifyMac([]byte(sig), mac, 100)
	// if err != nil {
	// 	t.Errorf("Could not verify mac for %s (mac = %v)", sig, mac)
	// }
	// if !matches {
	// 	t.Errorf("Client's Mac couldn't be verified by server")
	// }
}

func TestNTLMv2NormalFlow(t *testing.T) {
        client := new(V2ClientSession)
        client.SetUserInfo("User", "Password", "Domain")
        
        server := new(V2ServerSession)
        server.SetUserInfo("User", "Password", "Domain")

        negotiate, err := client.GenerateNegotiateMessage()
        if err != nil {
                t.Errorf("Could not generate negotiate message: %s", err)
                return
        }
        
        server.ProcessNegotiateMessage(negotiate)
        challenge, err := server.GenerateChallengeMessage()
        if err != nil {
                t.Errorf("Could not generate challenge message: %s", err)
                return
        }
        
        client.ProcessChallengeMessage(challenge)
        authenticateOut, err := client.GenerateAuthenticateMessage()
        if err != nil {
                t.Errorf("Could not generate authenticate message: %s", err)
                return
        }
        
        authenticateIn, err := ParseAuthenticateMessage(authenticateOut.Bytes(), 2)
        if err != nil {
                t.Errorf("Could not parse authenticate message: %s", err)
                return
        }
        
        err = server.ProcessAuthenticateMessage(authenticateIn)
        if err != nil {
                t.Errorf("Failed to authenticate: %s", err)
                return
        }
}

func TestNTLMv2WrongPassword(t *testing.T) {
        client := new(V2ClientSession)
        client.SetUserInfo("User", "Password", "Domain")
        
        server := new(V2ServerSession)
        server.SetUserInfo("User", "Password2", "Domain")

        negotiate, err := client.GenerateNegotiateMessage()
        if err != nil {
                t.Errorf("Could not generate negotiate message: %s", err)
                return
        }
        
        server.ProcessNegotiateMessage(negotiate)
        challenge, err := server.GenerateChallengeMessage()
        if err != nil {
                t.Errorf("Could not generate challenge message: %s", err)
                return
        }
        
        client.ProcessChallengeMessage(challenge)
        authenticateOut, err := client.GenerateAuthenticateMessage()
        if err != nil {
                t.Errorf("Could not generate authenticate message: %s", err)
                return
        }
        
        authenticateIn, err := ParseAuthenticateMessage(authenticateOut.Bytes(), 2)
        if err != nil {
                t.Errorf("Could not parse authenticate message: %s", err)
                return
        }
        
        err = server.ProcessAuthenticateMessage(authenticateIn)
        if err == nil {
                t.Errorf("Authentication succeeded with wrong password: %s", err)
                return
        }
}

func TestNTLMv2AvTimestamp(t *testing.T) {
        client := new(V2ClientSession)
        client.SetUserInfo("User", "Password", "Domain")
        
        server := new(V2ServerSession)
        server.SetUserInfo("User", "Password2", "Domain")

        negotiate, err := client.GenerateNegotiateMessage()
        if err != nil {
                t.Errorf("Could not generate negotiate message: %s", err)
                return
        }
        
        server.ProcessNegotiateMessage(negotiate)
        challenge, err := server.GenerateChallengeMessage()
        if err != nil {
                t.Errorf("Could not generate challenge message: %s", err)
                return
        }
        
        challenge.TargetInfo.PrependAvPairString(MsvAvTimestamp, "0")
        
        client.ProcessChallengeMessage(challenge)
        authenticateOut, err := client.GenerateAuthenticateMessage()
        if err != nil {
                t.Errorf("Could not generate authenticate message: %s", err)
                return
        }
        
        authenticateIn, err := ParseAuthenticateMessage(authenticateOut.Bytes(), 2)
        if err != nil {
                t.Errorf("Could not parse authenticate message: %s", err)
                return
        }
        
        err = server.ProcessAuthenticateMessage(authenticateIn)
        if err == nil {
                t.Errorf("Authentication succeeded with wrong password")
                return
        }
}

func TestNTLMv2LMOnly(t *testing.T) {
        client := new(V2ClientSession)
        client.SetUserInfo("User", "Password", "Domain")
        
        server := new(V2ServerSession)
        server.SetUserInfo("User", "Password", "Domain")

        negotiate, err := client.GenerateNegotiateMessage()
        if err != nil {
                t.Errorf("Could not generate negotiate message: %s", err)
                return
        }
        
        server.ProcessNegotiateMessage(negotiate)
        challenge, err := server.GenerateChallengeMessage()
        if err != nil {
                t.Errorf("Could not generate challenge message: %s", err)
                return
        }
        
        client.ProcessChallengeMessage(challenge)
        client.ntChallengeResponse[0] = client.ntChallengeResponse[0]+1 // make NT Hash invalid (but well formed)
        authenticateOut, err := client.GenerateAuthenticateMessage()
        if err != nil {
                t.Errorf("Could not generate authenticate message: %s", err)
                return
        }
        
        authenticateIn, err := ParseAuthenticateMessage(authenticateOut.Bytes(), 2)
        if err != nil {
                t.Errorf("Could not parse authenticate message: %s", err)
                return
        }
        
        err = server.ProcessAuthenticateMessage(authenticateIn)
        if err != nil {
                t.Errorf("Failed to authenticate: %s", err)
                return
        }
}

func TestNTLMv2LMOnlyRequireNt(t *testing.T) {
        client := new(V2ClientSession)
        client.SetUserInfo("User", "Password", "Domain")
        
        server := new(V2ServerSession)
        server.SetUserInfo("User", "Password", "Domain")
        server.SetRequireNtHash(true)

        negotiate, err := client.GenerateNegotiateMessage()
        if err != nil {
                t.Errorf("Could not generate negotiate message: %s", err)
                return
        }
        
        server.ProcessNegotiateMessage(negotiate)
        challenge, err := server.GenerateChallengeMessage()
        if err != nil {
                t.Errorf("Could not generate challenge message: %s", err)
                return
        }
        
        client.ProcessChallengeMessage(challenge)
        client.ntChallengeResponse[0] = client.ntChallengeResponse[0]+1 // make NT Hash invalid (but well formed)
        authenticateOut, err := client.GenerateAuthenticateMessage()
        if err != nil {
                t.Errorf("Could not generate authenticate message: %s", err)
                return
        }
        
        authenticateIn, err := ParseAuthenticateMessage(authenticateOut.Bytes(), 2)
        if err != nil {
                t.Errorf("Could not parse authenticate message: %s", err)
                return
        }
        
        err = server.ProcessAuthenticateMessage(authenticateIn)
        if err == nil {
                t.Errorf("Authentication succeeded with invalid NT hash, although server is configured to require valid NT hash")
                return
        }
}

func TestNTLMv2WithDomain(t *testing.T) {
	authenticateMessage := "TlRMTVNTUAADAAAAGAAYALYAAADSANIAzgAAADQANABIAAAAIAAgAHwAAAAaABoAnAAAABAAEACgAQAAVYKQQgUCzg4AAAAPYQByAHIAYQB5ADEAMgAuAG0AcwBnAHQAcwB0AC4AcgBlAHUAdABlAHIAcwAuAGMAbwBtAHUAcwBlAHIAcwB0AHIAZQBzAHMAMQAwADAAMAAwADgATgBZAEMAVgBBADEAMgBTADIAQwBNAFMAQQBPYrLjU4h0YlWZeEoNvTJtBQMnnJuAeUwsP+vGmAHNRBpgZ+4ChQLqAQEAAAAAAACPFEIFjx7OAQUDJ5ybgHlMAAAAAAIADgBSAEUAVQBUAEUAUgBTAAEAHABVAEsAQgBQAC0AQwBCAFQAUgBNAEYARQAwADYABAAWAFIAZQB1AHQAZQByAHMALgBuAGUAdAADADQAdQBrAGIAcAAtAGMAYgB0AHIAbQBmAGUAMAA2AC4AUgBlAHUAdABlAHIAcwAuAG4AZQB0AAUAFgBSAGUAdQB0AGUAcgBzAC4AbgBlAHQAAAAAAAAAAAANuvnqD3K88ZpjkLleL0NW"

	server := new(V2ServerSession)
	server.SetUserInfo("blahblah", "Welcome1", "blahblah")

	authenticateData, _ := base64.StdEncoding.DecodeString(authenticateMessage)
	a, _ := ParseAuthenticateMessage(authenticateData, 2)

	serverChallenge, _ := hex.DecodeString("3d74b2d04ebe1eb3")
	server.SetServerChallenge(serverChallenge)

	err := server.ProcessAuthenticateMessage(a)
	if err != nil {
		t.Errorf("Could not process authenticate message: %s\n", err)
	}
}

func TestWindowsTimeConversion(t *testing.T) {
	// From http://davenport.sourceforge.net/ntlm.html#theType3Message
	// Next, the blob is constructed. The timestamp is the most tedious part of this; looking at the clock on my desk,
	// it's about 6:00 AM EDT on June 17th, 2003. In Unix time, that would be 1055844000 seconds after the Epoch.
	// Adding 11644473600 will give us seconds after January 1, 1601 (12700317600). Multiplying by 107 (10000000)
	// will give us tenths of a microsecond (127003176000000000). As a little-endian 64-bit value, this is
	// "0x0090d336b734c301" (in hexadecimal).
	unix := time.Unix(1055844000, 0)
	result := timeToWindowsFileTime(unix)
	checkV2Value(t, "Timestamp", result, "0090d336b734c301", nil)
}

// runNTLMv2WithEmptyLm authenticates against a server that knows
// serverPassword, with an AUTHENTICATE message whose LmChallengeResponse is
// empty, as the Windows App on macOS, iOS and Android sends it.
func runNTLMv2WithEmptyLm(t *testing.T, serverPassword string) error {
	client := new(V2ClientSession)
	client.SetUserInfo("User", "Password", "Domain")

	server := new(V2ServerSession)
	server.SetUserInfo("User", serverPassword, "Domain")

	negotiate, err := client.GenerateNegotiateMessage()
	if err != nil {
		t.Fatalf("Could not generate negotiate message: %s", err)
	}
	server.ProcessNegotiateMessage(negotiate)
	challenge, err := server.GenerateChallengeMessage()
	if err != nil {
		t.Fatalf("Could not generate challenge message: %s", err)
	}
	client.ProcessChallengeMessage(challenge)
	authenticateOut, err := client.GenerateAuthenticateMessage()
	if err != nil {
		t.Fatalf("Could not generate authenticate message: %s", err)
	}
	authenticateOut.LmChallengeResponse, _ = CreateBytePayload([]byte{})

	authenticateIn, err := ParseAuthenticateMessage(authenticateOut.Bytes(), 2)
	if err != nil {
		t.Fatalf("Could not parse authenticate message with an empty LM response: %s", err)
	}
	if authenticateIn.LmV2Response != nil {
		t.Errorf("LmV2Response should be nil for an empty LM response")
	}
	return server.ProcessAuthenticateMessage(authenticateIn)
}

func TestNTLMv2EmptyLmResponse(t *testing.T) {
	if err := runNTLMv2WithEmptyLm(t, "Password"); err != nil {
		t.Errorf("Failed to authenticate with an empty LM response: %s", err)
	}
}

func TestNTLMv2EmptyLmResponseWrongPassword(t *testing.T) {
	if err := runNTLMv2WithEmptyLm(t, "Password2"); err == nil {
		t.Errorf("Authentication succeeded with wrong password and an empty LM response")
	}
}

// A truncated LM response is still rejected; only an empty one is accepted.
func TestParseAuthenticateTruncatedLmResponse(t *testing.T) {
	client := new(V2ClientSession)
	client.SetUserInfo("User", "Password", "Domain")
	server := new(V2ServerSession)
	negotiate, _ := client.GenerateNegotiateMessage()
	server.ProcessNegotiateMessage(negotiate)
	challenge, _ := server.GenerateChallengeMessage()
	client.ProcessChallengeMessage(challenge)

	for _, n := range []int{1, 23} {
		authenticate, _ := client.GenerateAuthenticateMessage()
		authenticate.LmChallengeResponse, _ = CreateBytePayload(make([]byte, n))
		if _, err := ParseAuthenticateMessage(authenticate.Bytes(), 2); err == nil {
			t.Errorf("Parsing an LM response of %d bytes should fail", n)
		}
	}
}
