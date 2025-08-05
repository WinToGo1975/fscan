//go:build !windows

package Plugins

import "github.com/shadow1ng/fscan/common"

func MiniDump(info *common.HostInfo) (err error) {
	return nil
}
