package nla_test

import (
	"encoding/hex"
	"testing"

	"github.com/shadow1ng/fscan/mylib/grdp/protocol/nla"
)

func TestEncodeDERTRequest(t *testing.T) {
	ntlm := nla.NewNTLMv2("", "", "")
	result := nla.EncodeDERTRequest([]nla.Message{ntlm.GetNegotiateMessage()}, nil, nil)
	actual := hex.EncodeToString(result)
	// Expected value updated after fixing parameter types from "" to nil
	expected := "3037a003020102a130302e302ca02a04284e544c4d535350000100000035820860000000000000000000000000000000000000000000000000"
	if actual != expected {
		t.Logf("actual  : %s", actual)
		t.Logf("expected: %s", expected)
		t.Error("DER encoding mismatch")
	}
}
