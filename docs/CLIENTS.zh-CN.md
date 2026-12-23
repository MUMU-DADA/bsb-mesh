# 用其他客户端接入 bsb-mesh 主网

[English](CLIENTS.md)

很多现成的空降助手客户端可以直接用 bsb-mesh 的节点：在客户端的设置里，把服务器地址换成任意一个主网节点就行。本页按客户端逐个写明在哪里改、填什么。每一条都是对照客户端的源码核对过的（版本见文末）。

- **主网节点地址**，例如 `https://bsb-mesh01.mumudada.xyz`。全部节点可以在任意节点控制台的「节点」页看到，也可以打开 `https://bsb-mesh01.mumudada.xyz/api/mirror/nodes`（每个节点的 `url`）。
- **一般只填根地址**：不带 `/api`，末尾不加 `/`。个别客户端要求不一样，下面会单独说明。节点本身也能处理末尾多余的 `/` 和多写的 `/api`。
- **不要填控制台页面的地址**：在浏览器里打开节点时，地址栏里会多出 `/dashboard`、`/monitor`、`/install` 这样的路径，直接复制过来，所有查询都会得到 404。只留到域名为止。
- **推荐用 bsb-mesh 自己的浏览器扩展**：它认识整个网络，会自动选节点、换节点，还能用节点的原生功能（身份、个性签名、头像）。下载方法见任意节点的 `/install` 页面。Safari 用油猴脚本版，不能标注和投票。

## 一览

| 客户端 | 能不能接入 | 在哪里改 | 填什么 |
|---|---|---|---|
| 我将如闪电般空降（浏览器扩展） | 能 | 选项 → 其他 → 服务器连接 → 主站 | `https://bsb-mesh01.mumudada.xyz` |
| 小电视空降助手 0.18.0（已停更） | 能 | 选项 → 其他 → 服务器连接 → 主站 | `https://bsb-mesh01.mumudada.xyz` |
| PiliPlus | 能 | 设置 → 其它设置 → 空降助手 → 服务器地址 | `https://bsb-mesh01.mumudada.xyz` |
| BiliPai | 能 | 设置 → 插件中心 → 空降助手 → 社区服务器 → 自定义服务器 | `https://bsb-mesh01.mumudada.xyz/api` |
| bilibili-linux | 不能 | 地址写死在程序里 | — |
| SponsorBlock（油管扩展） | 能 | 选项 → 高级 → 服务器地址 | `https://bsb-mesh01.mumudada.xyz` |
| FreeTube | 能 | 设置 → SponsorBlock | `https://bsb-mesh01.mumudada.xyz` |
| ReVanced Extended | 能 | SponsorBlock → 常规设置 → 更改 API URL | `https://bsb-mesh01.mumudada.xyz`（只能这样写） |
| yt-dlp | 能 | 命令行 `--sponsorblock-api` | `https://bsb-mesh01.mumudada.xyz` |
| mpv_sponsorblock | 能 | `script-opts/sponsorblock.conf` | `server_address=https://bsb-mesh01.mumudada.xyz` |
| iSponsorBlockTV | 能 | `iSponsorBlockTV setup` → SponsorBlock API URL | `https://bsb-mesh01.mumudada.xyz/api/`（必须以 `/api/` 结尾） |
| Kodi 插件 script.service.sponsorblock | 能 | 插件设置（专家级）→ API → Server Domain | `bsb-mesh01.mumudada.xyz`（只填域名） |
| Tubular | 大概能 | 设置 → SponsorBlock → API Url | 大概是 `https://bsb-mesh01.mumudada.xyz/api/`（未核实） |
| LibreTube、SmartTube、PipePipe | 不能 | 地址写死，或只能在官方地址之间切换 | — |

## B 站

### 我将如闪电般空降（浏览器扩展，BilibiliSponsorBlock/plugin）

1. 点浏览器工具栏上的扩展图标，再点「选项」。
2. 打开「其他」标签页，找到「服务器连接」。
3. 在「主站」一行的输入框里填 `https://bsb-mesh01.mumudada.xyz`，点「保存」。浏览器会问能否访问这个地址，选允许。
4. 点「检测」，确认能连上。
5. 想要主站连不上时自动换节点：点开「备用地址」，填另一个主网节点，点「添加并检测」。

要注意：

- 「启用Beta测试服务器」打开时，服务器设置整块都会隐藏，所有请求都发往本机 `http://127.0.0.1:9876`。接主网时要关掉它。
- 改成自己的主站以后，扩展就不再跟随它自带的官方列表，只用你填的主站和备用地址。点「重置」可以恢复。
- **一次导入全部节点**：在「服务器连接」最上面的框里粘贴 `https://bsb-mesh01.mumudada.xyz/api/mirror/nodes`，点「读取/导入」，勾选节点后点「授权并应用」。这个功能在她们 2026-12-17 之后的代码里才有，12-15 发布的 0.25.2 还不认这种地址。另外，这样导入会**替换**掉原来的备用地址列表。

### 小电视空降助手（hanydd/BilibiliSponsorBlock，0.18.0）

这个项目已经停止，它自带的服务器也已关闭，不改地址就用不了。改法和上一个一样：「选项」→「其他」→「服务器连接」→「主站」，填 `https://bsb-mesh01.mumudada.xyz`，点「保存」。这个版本没有导入节点列表的功能。

### PiliPlus

1. 「我的」页右上角的齿轮（设置）→「其它设置」。
2. 打开「空降助手」右边的开关，再点进「空降助手」。
3. 点「服务器地址」，填 `https://bsb-mesh01.mumudada.xyz`，点「确定」。
4. 看「服务器状态」，显示「正常」就好了（点一下会重新检测）。

PiliPlus 会把输入的文字原样保存，前后不要多打空格。改完马上生效。

### BiliPai

1. 设置 →「插件中心 (Beta)」→「空降助手」，先启用这个插件。
2. 在「数据来源与本地引擎」里，数据来源要包含远程服务器（选「仅本地引擎」时看不到下一步的设置）。
3. 点「社区服务器」，选「自定义服务器」，在「API 地址」里填 `https://bsb-mesh01.mumudada.xyz/api`，点「保存」。只填 `https://bsb-mesh01.mumudada.xyz` 也行，BiliPai 会自动补上 `/api`。

自定义服务器时，BiliPai 只用你填的地址，不会再自动退回它自带的备用服务器。

### 不能接入的

- **bilibili-linux**：服务器地址 `https://bsbsb.top/api` 写死在程序里，设置里改不了（这个地址的服务已经停止）。
- **pilipala、BiliRoamingX、bv**：源码里没有空降助手功能。
- **BiliRoaming、BBLL**：拿不到源码，无法确认。

## YouTube

这些客户端只用来看 YouTube。主网节点同时提供 YouTube 的片段。

### SponsorBlock（浏览器扩展）

扩展的选项 → 「高级」标签页 → 服务器地址框，填 `https://bsb-mesh01.mumudada.xyz`，点保存。打开了「测试服务器」开关时，这个框会隐藏。中文界面的确切字样在它单独的翻译仓库里，这里没有核对。

### FreeTube

设置 → 「SponsorBlock」→ 打开「开启赞助商区域」，在下面的地址框（提示文字是「赞助商区域调用的API地址」）里填 `https://bsb-mesh01.mumudada.xyz`，然后点一下框外面就会保存。末尾的 `/` 和 `/api` 会被自动去掉。FreeTube 的 DeArrow 标题也会用这个地址。

### ReVanced Extended

ReVanced 设置 →「SponsorBlock」→「常规设置」→「更改 API URL」，填 `https://bsb-mesh01.mumudada.xyz`，点确定。只能填根地址：末尾带 `/` 或 `/api`，它会提示「API URL 无效」。

### yt-dlp

```bash
yt-dlp --sponsorblock-mark all --sponsorblock-api https://bsb-mesh01.mumudada.xyz <视频地址>
```

`--sponsorblock-api` 只和 `--sponsorblock-mark` 或 `--sponsorblock-remove` 一起才起作用，而且只对 YouTube 视频有效。

### mpv（po5/mpv_sponsorblock）

在 mpv 配置目录的 `script-opts/sponsorblock.conf` 里写：

```
server_address=https://bsb-mesh01.mumudada.xyz
```

末尾不要加 `/`。mpv 启动时才读这个文件。

### iSponsorBlockTV

运行 `iSponsorBlockTV setup`，把「SponsorBlock API URL」改成 `https://bsb-mesh01.mumudada.xyz/api/`。也可以直接改数据目录里 `config.json` 的 `sponsorblock_api_url`。这个值**必须以 `/api/` 结尾**，少了最后的 `/` 就会拼错地址。改完要重启它。

### Kodi（script.service.sponsorblock）

插件设置要切到「专家」级别才看得到：「API」→「Server Domain」，只填域名 `bsb-mesh01.mumudada.xyz`，不要写 `https://`，也不要写路径。改完马上生效。

### Tubular

设置 →「SponsorBlock」→ 打开「Enable SponsorBlock」→「API Url」。它的默认值是 `https://sponsor.ajay.app/api/`，所以大概要填 `https://bsb-mesh01.mumudada.xyz/api/`。地址怎么拼在它另一个仓库里，这里没有核对。

### 不能接入的

- **LibreTube**：服务器地址 `https://sponsor.ajay.app` 写死在程序里。
- **SmartTube**：只有一个「使用备用服务器」开关，不能填地址。
- **PipePipe**：读取片段的地址写死成 `https://sponsor.ajay.app/api/`。

## 被封禁或限速时找谁

封禁由一个网络的锚点节点共同决定，限速是每个节点自己的设置，所以申诉要找对应的运营者，而不是客户端或节点程序的作者。运营者公开了联系方式的话，在任一节点看板的「治理」页（锚点卡片上）和那个节点的「本节点」页能看到；客户端可以从 `GET /mesh/v1/nodes` 里各节点的 `contact` 取到。公开与否由运营者决定，一个网络的锚点都没公开时，「治理」页会写明暂时没有申诉途径。

## 依据

下面是核对时用的源码版本。客户端更新以后，菜单名字可能会变。

| 客户端 | 仓库 | 提交（日期） |
|---|---|---|
| 我将如闪电般空降 | BilibiliSponsorBlock/plugin | `47c1c711`（2026-12-19）；已发布的 0.25.2 是 `7ce449fb` |
| 小电视空降助手 | hanydd/BilibiliSponsorBlock | 0.18.0，`97899fd4`（2026-11-28） |
| PiliPlus | bggRGjQaUbCoE/PiliPlus | `b361d3e`（2026-12-16） |
| BiliPai | jay3-yy/BiliPai | `a6fabf8`（2026-12-17） |
| bilibili-linux | msojocs/bilibili-linux | `33d2af8`（2026-12-17） |
| SponsorBlock | ajayyy/SponsorBlock | `822f9d04`（2026-12-19，6.1.7） |
| FreeTube | FreeTubeApp/FreeTube | `dbe4b91`（2026-12-17） |
| ReVanced Extended | inotia00/revanced-patches | `54ce1d4`（2026-03-10） |
| yt-dlp | yt-dlp/yt-dlp | `484e9d2`（2026-12-14） |
| mpv_sponsorblock | po5/mpv_sponsorblock | `7785c14`（2023-01-30） |
| iSponsorBlockTV | dmunozv04/iSponsorBlockTV | `ecc2ed0`（2026-11-27） |
| Kodi 插件 | siku2/script.service.sponsorblock | `68bc6a7`（2026-08-19） |
| Tubular | polymorphicshade/Tubular | `e2ca29f`（2026-07-06） |
| LibreTube | libre-tube/LibreTube | `fdaac35`（2026-12-16） |
| SmartTube | yuliskov/SmartTube | `03e17e3`（2026-12-19） |
| PipePipe | InfinityLoop1308/PipePipeExtractor | `81fe8ef`（2026-12-15） |
