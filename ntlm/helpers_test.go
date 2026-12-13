//Copyright 2013 Thomson Reuters Global Resources. BSD License please see License file for more information

package ntlm

import (
	"bytes"
	"encoding/hex"
	"testing"
)

func TestUTf16ToString(t *testing.T) {
	expected, _ := hex.DecodeString("5500730065007200")
	result := utf16FromString("User")
	if !bytes.Equal(expected, result) {
		t.Errorf("UTF16ToString failed got %s expected %s", hex.EncodeToString(result), "5500730065007200")
	}
}

func TestMacsEquals(t *testing.T) {
	// the MacsEqual should ignore the values in the second 4 bytes
	firstSlice := []byte{0xf1, 0xf2, 0xf3, 0xf4, 0xf5, 0xf6, 0xf7, 0xf8, 0xf9, 0xf0, 0xfa, 0xfb, 0xfc, 0xfd, 0xfe, 0xff}
	secondSlice := []byte{0xf1, 0xf2, 0xf3, 0xf4, 0x00, 0x00, 0x00, 0x00, 0xf9, 0xf0, 0xfa, 0xfb, 0xfc, 0xfd, 0xfe, 0xff}
	if !MacsEqual(firstSlice, secondSlice) {
		t.Errorf("Expected MacsEqual(%v, %v) to be true", firstSlice, secondSlice)
	}
}

func TestMacsEqualsFail(t *testing.T) {
	// the last bytes in the following test case should cause MacsEqual to return false
	firstSlice := []byte{0xf1, 0xf2, 0xf3, 0xf4, 0xf5, 0xf6, 0xf7, 0xf8, 0xf9, 0xf0, 0xfa, 0xfb, 0xfc, 0xfd, 0xfe, 0xff}
	secondSlice := []byte{0xf1, 0xf2, 0xf3, 0xf4, 0x00, 0x00, 0x00, 0x00, 0xf9, 0xf0, 0xfa, 0xfb, 0xfc, 0xfd, 0xfe, 0xfe}
	if MacsEqual(firstSlice, secondSlice) {
		t.Errorf("Expected MacsEqual(%v, %v) to be false", firstSlice, secondSlice)
	}
}

func TestUtf16FromStringNonASCII(t *testing.T) {
	cases := []struct {
		in       string
		expected string
	}{
		{"User", "5500730065007200"},
		{"é", "e900"}, // U+00E9, high byte is zero
		{"Ā", "0001"}, // U+0100
		{"€", "ac20"}, // U+20AC
		{"Пароль", "1f04300440043e043b044c04"},
		{"😀", "3dd800de"}, // U+1F600, surrogate pair D83D DE00
	}
	for _, c := range cases {
		result := utf16FromString(c.in)
		if hex.EncodeToString(result) != c.expected {
			t.Errorf("utf16FromString(%q) = %s, expected %s", c.in, hex.EncodeToString(result), c.expected)
		}
		if back := utf16ToString(result); back != c.in {
			t.Errorf("utf16ToString(utf16FromString(%q)) = %q", c.in, back)
		}
	}
}
