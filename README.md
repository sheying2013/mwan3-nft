# mwan3-nft

基于 OpenWrt mwan3 2.12.5 的实验性原生 nftables 后端，以及延续传统布局的 LuCI 管理界面。

## 包含内容

- `pkg/`：mwan3 服务、IPv4/IPv6 nftables 规则生成、策略路由、连接跟踪、接口追踪与 ubus 状态接口。
- `luci-app-mwan3/`：LuCI 页面、RPC 权限、菜单和翻译。
- 默认配置为通用示例，不含任何实际设备配置。

## 功能与依赖

支持接口追踪、基于 metric/weight 的负载均衡与故障回退、sticky 规则以及 IPv4/IPv6 独立策略。后端使用独立的 `ip mwan3` 与 `ip6 mwan3` 表。

依赖由包 Makefile 定义，包括 `ip-full`、`nftables-json`、`coreutils-stat`、`coreutils-od`、`rpcd-mod-ucode`、`jshn` 与 `libgcc1`。

## 构建

使用与你的目标固件、架构和 ABI 匹配的 OpenWrt/ImmortalWrt SDK 或完整构建树。

1. 将 `pkg/` 放入构建树的本地 package/feed，替换所选的旧 mwan3 包定义，避免重复包。
2. 将 `luci-app-mwan3/` 放入 LuCI feed 的 `applications/`，保留其相对 `luci.mk` 路径。
3. 通过 `make menuconfig` 选择对应包，再运行目标包编译。

```sh
make package/mwan3/compile V=s
make package/luci-app-mwan3/compile V=s
```

## 升级注意

这是独立 fork，不是 OpenWrt 上游官方发布。升级前备份 `/etc/config/mwan3` 与 `/etc/mwan3.user`，保留旧软件包以便回退。旧 iptables 后端的停止脚本和自定义路由钩子可能与原生后端冲突，升级时需按实际环境迁移；不要整表清空防火墙或批量删除策略路由。

配置中的 `mmx_mask` 必须与其它使用 fwmark 的服务协调。外部 nft set 必须符合后端要求的地址族、表和元素类型。

## 运行状态与容量边界

`2.12.5-r1004` 源码包含首次探测成功事件恢复、空 FIB 转储兼容和 LuCI 直连集合解析修复。

- 退休事务缓存只在 `recycle/` 中保留最近最多 16 项、累计最多 2048 KiB（按 `du -sk` 计量）；每次回收后裁剪，单项超预算也淘汰。该值不含目录本身开销、未知文件和活动事务。
- `current` 指向的代际、保留代际与 `pending` 恢复日志不按退休缓存预算删除；因此 2 MiB 不是整个运行状态目录的硬上限，回收瞬间也可能暂时超出。
- hotplug 失败文件只保存固定大小的待处理标记；错误详情进入系统循环日志，不再逐次追加。成功完整 reload 清除此标记。
- mwan3 使用系统日志，不另建无限追加日志。系统日志轮转和其它应用的日志限额由设备配置管理，本包不会覆盖全机日志、FTP 或 OpenClash 设置。
- 自定义旧路由钩子须手动迁移：启用原生后端后停止向主路由表重复追加默认路由，由 netifd 管理。仓库默认 `mwan3.user` 为空示例，不包含任何设备专用钩子。

## 回归测试

测试只使用 Python 标准库、POSIX shell 和合成文件，不访问路由器、不修改系统路由；测试目录自动清理。

```sh
python3 -B -m unittest discover -s tests -p test_dec3_outage.py -v
```

GitHub Actions 对每次 push / pull request 执行此回归及 shell 语法检查。它覆盖模拟 I/O 下的故障路径与容量边界，不替代真实内核、procd 或固件 SDK 构建验收。

## 发布范围

本仓库只包含通用产品源码、默认示例和白名单内的合成回归测试。运维工具、设备配置、运行日志、截图、备份、构建工作目录、测试现场记录及内部进度文档均不属于公开仓库内容。

## 来源与许可证

- mwan3 基线：[openwrt/packages](https://github.com/openwrt/packages/tree/master/net/mwan3)，2.12.5。
- LuCI 基线：[openwrt/luci](https://github.com/openwrt/luci/tree/master/applications/luci-app-mwan3)。
- 保留原源码版权和翻译署名；许可证为 GPL-2.0，见 `LICENSE`。
