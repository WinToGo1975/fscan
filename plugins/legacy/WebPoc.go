package Plugins

import (
	"github.com/shadow1ng/fscan/common"
	"github.com/shadow1ng/fscan/webscan"
)

// WebPoc 直接执行Web漏洞扫描
func WebPoc(info *common.HostInfo) error {
	if common.DisablePocScan {
		return nil
	}
	WebScan.WebScan(info)
	return nil
}
