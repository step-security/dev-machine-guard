//go:build !selfupdate_testkeys

package firewall

// Release builds: the signature checks can never be skipped, the firewall is
// never downloaded at run time (only the bundled zip is installed), and
// neither DMG_TEST_FIREWALL_* name exists in the binary.

const testkeysBuild = false

func testFirewallUnsigned() bool { return false }

func testFirewallDownload() bool { return false }
