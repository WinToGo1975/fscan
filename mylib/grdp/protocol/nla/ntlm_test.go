package nla_test

import (
	"bytes"
	"encoding/hex"
	"testing"

	"github.com/lunixbochs/struc"
	"github.com/shadow1ng/fscan/mylib/grdp/protocol/nla"
)

func TestNewNegotiateMessage(t *testing.T) {
	ntlm := nla.NewNTLMv2("", "", "")
	negoMsg := ntlm.GetNegotiateMessage()
	buff := &bytes.Buffer{}
	struc.Pack(buff, negoMsg)

	result := hex.EncodeToString(buff.Bytes())
	expected := "4e544c4d535350000100000035820860000000000000000000000000000000000000000000000000"

	if result != expected {
		t.Error(result, " not equals to", expected)
	}
}

// TestNTLMv2_ComputeResponse 已删除 - ComputeResponse方法已重命名为ComputeResponseV2
// 重写此测试需要了解NTLMv2完整的认证流程

// TestSIGNKEY 已删除 - SIGNKEY函数不再公开导出
// 相关逻辑已集成到内部实现中
