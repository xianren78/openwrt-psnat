# SPDX-License-Identifier: GPL-2.0-only
include $(TOPDIR)/rules.mk
include $(INCLUDE_DIR)/kernel.mk

PKG_NAME:=psnat
PKG_VERSION:=0.9.0
PKG_RELEASE:=1
PKG_LICENSE:=GPL-2.0-only
PKG_EXTMOD_SUBDIRS:=kmod

include $(INCLUDE_DIR)/package.mk

define KernelPackage/psnat
  SUBMENU:=Netfilter Extensions
  TITLE:=Policy & ECMP-aware IPv4 source NAT kernel module
  DEPENDS:=+kmod-nf-conntrack +kmod-nf-nat
  KCONFIG:=CONFIG_NF_CONNTRACK_LABELS=y
  FILES:=$(PKG_BUILD_DIR)/kmod/psnat.ko
  AUTOLOAD:=$(call AutoProbe,psnat)
endef

define KernelPackage/psnat/description
  Policy-driven IPv4 source NAT hook supporting cross-block port pools (MAP-E),
  dynamic masquerade (PPPoE/DHCP/bypass router), UDP Endpoint-Independent
  Mapping (EIM), and passive TCP+UDP ECMP RTT-aware source port selection.
endef

define Package/psnat-ctl
  SECTION:=net
  CATEGORY:=Network
  SUBMENU:=Firewall
  TITLE:=Control CLI for kmod-psnat
  DEPENDS:=+kmod-psnat
endef

define Package/psnat-ctl/description
  Zero-dependency Generic Netlink userspace control utility (/usr/sbin/psnat-ctl)
  for managing psnat kernel policies and ECMP/EIM diagnostics.
endef

define Package/psnat
  SECTION:=net
  CATEGORY:=Network
  SUBMENU:=Firewall
  TITLE:=UCI service and hotplug integration for kmod-psnat
  DEPENDS:=+psnat-ctl
  PKGARCH:=all
endef

define Package/psnat/description
  UCI configuration, procd init script, and netifd hotplug integration for
  managing psnat policies on PPPoE, DHCP, static WAN, and bypass-router interfaces.
endef

define Package/psnat/conffiles
/etc/config/psnat
endef

define Build/Prepare
	mkdir -p $(PKG_BUILD_DIR)/kmod $(PKG_BUILD_DIR)/tools
	$(CP) $(CURDIR)/../../kernel/psnat.c $(CURDIR)/../../kernel/psnat_uapi.h \
		$(CURDIR)/../../kernel/selector.h $(PKG_BUILD_DIR)/kmod/
	printf 'obj-m := psnat.o\n' > $(PKG_BUILD_DIR)/kmod/Kbuild
	$(CP) $(CURDIR)/../../tools/psnat-ctl.c $(PKG_BUILD_DIR)/tools/
endef

define Build/Compile
	$(KERNEL_MAKE) M="$(PKG_BUILD_DIR)/kmod" modules
	$(TARGET_CC) $(TARGET_CFLAGS) -std=c11 -Wall -Wextra \
		-I$(PKG_BUILD_DIR)/kmod $(TARGET_LDFLAGS) \
		$(PKG_BUILD_DIR)/tools/psnat-ctl.c -o $(PKG_BUILD_DIR)/psnat-ctl
endef

define Package/psnat-ctl/install
	$(INSTALL_DIR) $(1)/usr/sbin
	$(INSTALL_BIN) $(PKG_BUILD_DIR)/psnat-ctl $(1)/usr/sbin/psnat-ctl
endef

define Package/psnat/install
	$(INSTALL_DIR) $(1)/etc/config $(1)/etc/init.d $(1)/etc/hotplug.d/iface $(1)/usr/sbin
	$(INSTALL_CONF) ./files/psnat.config $(1)/etc/config/psnat
	$(INSTALL_BIN) ./files/psnat.init $(1)/etc/init.d/psnat
	$(INSTALL_DATA) ./files/psnat.hotplug $(1)/etc/hotplug.d/iface/95-psnat
	$(INSTALL_BIN) ./files/psnat-sync $(1)/usr/sbin/psnat-sync
	$(INSTALL_DIR) $(1)/usr/share/psnat $(1)/usr/share/nftables.d/chain-post/forward
	$(INSTALL_DATA) ./files/psnat-eif.nft $(1)/usr/share/psnat/eif.nft
	$(INSTALL_DATA) ./files/psnat-eif-input.nft $(1)/usr/share/psnat/eif-input.nft
	$(LN) /var/run/psnat-eif.nft $(1)/usr/share/nftables.d/chain-post/forward/90-psnat-eif.nft
endef

# psnat-sync creates these links, since the chain is named after the zone.
define Package/psnat/prerm
#!/bin/sh
[ -n "$${IPKG_INSTROOT}" ] || rm -f /usr/share/nftables.d/chain-post/input_*/90-psnat-eif.nft
exit 0
endef

$(eval $(call KernelPackage,psnat))
$(eval $(call BuildPackage,psnat-ctl))
$(eval $(call BuildPackage,psnat))
