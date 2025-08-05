//go:build !windows

package Plugins

import "github.com/shadow1ng/fscan/common"
	"github.com/shadow1ng/fscan/common/output"

func MiniDump(info *common.HostInfo) (err error) {
	return nil
}
