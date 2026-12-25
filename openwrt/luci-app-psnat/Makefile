# SPDX-License-Identifier: GPL-2.0-only
include $(TOPDIR)/rules.mk

PKG_NAME:=luci-app-psnat
PKG_VERSION:=0.9.0
PKG_RELEASE:=1

LUCI_TITLE:=LuCI support for PSNAT (Policy & ECMP-aware SNAT)
LUCI_DESCRIPTION:=Configure PSNAT policies for PPPoE, DHCP, static WAN, and bypass routers, and monitor live ECMP/EIM kernel statistics.
LUCI_DEPENDS:=+psnat
LUCI_PKGARCH:=all

define Package/$(PKG_NAME)/postinst
#!/bin/sh
if [ -z "$$IPKG_INSTROOT" ]; then
	rm -f /tmp/luci-indexcache.*
	rm -rf /tmp/luci-modulecache/
	/etc/init.d/rpcd reload 2>/dev/null || true
fi
exit 0
endef

include $(TOPDIR)/feeds/luci/luci.mk

# call BuildPackage - OpenWrt buildroot signature
