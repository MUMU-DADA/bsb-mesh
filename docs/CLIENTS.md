# Using other clients with the bsb-mesh main network

[简体中文](CLIENTS.zh-CN.md)

Many existing SponsorBlock clients work with bsb-mesh nodes as they are: in the client's settings, replace the server address with any node of the main network. This page says, client by client, where to change it and what to type. Every entry was checked against the client's source code (versions at the end).

- **Main network nodes**, for example `https://bsb-mesh01.mumudada.xyz`. All of them are listed on the "Nodes" page of any node's console, and at `https://bsb-mesh01.mumudada.xyz/api/mirror/nodes` (the `url` of each node).
- **Usually only the root address**: no `/api`, no `/` at the end. The few clients that want something else are marked below. The nodes themselves also cope with an extra `/` at the end or an extra `/api`.
- **Not the address of a console page**: a node opened in a browser shows a path such as `/dashboard`, `/monitor` or `/install` in the address bar. Copied as it is, every lookup gets a 404. Keep only the part up to the host name.
- **The bsb-mesh browser extension is the recommended client**: it knows the whole network, picks and changes nodes by itself, and has the network's own features (identities, a line about yourself, a picture). How to get it: the `/install` page of any node. For Safari it comes as a userscript, without marking and voting.

## At a glance

| Client | Works? | Where | What to type |
|---|---|---|---|
| BiliFlashDrop / 我将如闪电般空降 (browser extension) | yes | Options → Advanced → Server Connection → Primary | `https://bsb-mesh01.mumudada.xyz` |
| 小电视空降助手 0.18.0 (discontinued) | yes | Options → 其他 → 服务器连接 → 主站 | `https://bsb-mesh01.mumudada.xyz` |
| PiliPlus | yes | 设置 → 其它设置 → 空降助手 → 服务器地址 | `https://bsb-mesh01.mumudada.xyz` |
| BiliPai | yes | Settings → Plugins → SponsorBlock → Community Server → Custom server | `https://bsb-mesh01.mumudada.xyz/api` |
| bilibili-linux | no | the address is built into the program | — |
| SponsorBlock (YouTube extension) | yes | Options → advanced → server address | `https://bsb-mesh01.mumudada.xyz` |
| FreeTube | yes | Settings → SponsorBlock | `https://bsb-mesh01.mumudada.xyz` |
| ReVanced Extended | yes | SponsorBlock → General → Change API URL | `https://bsb-mesh01.mumudada.xyz` (exactly this form) |
| yt-dlp | yes | `--sponsorblock-api` | `https://bsb-mesh01.mumudada.xyz` |
| mpv_sponsorblock | yes | `script-opts/sponsorblock.conf` | `server_address=https://bsb-mesh01.mumudada.xyz` |
| iSponsorBlockTV | yes | `iSponsorBlockTV setup` → SponsorBlock API URL | `https://bsb-mesh01.mumudada.xyz/api/` (must end in `/api/`) |
| Kodi add-on script.service.sponsorblock | yes | add-on settings (Expert) → API → Server Domain | `bsb-mesh01.mumudada.xyz` (the host only) |
| Tubular | probably | Settings → SponsorBlock → API Url | probably `https://bsb-mesh01.mumudada.xyz/api/` (not checked) |
| LibreTube, SmartTube, PipePipe | no | address built in, or only a switch between official servers | — |

## Bilibili

### BiliFlashDrop / 我将如闪电般空降 (browser extension, BilibiliSponsorBlock/plugin)

1. Click the extension's icon in the toolbar, then "Options".
2. Open the "Advanced" tab (其他) and find "Server Connection" (服务器连接).
3. Type `https://bsb-mesh01.mumudada.xyz` into the "Primary" (主站) row and click "Save" (保存). The browser asks whether the extension may reach that address: allow it.
4. Click "Check" (检测) to see that it answers.
5. To have another node take over when this one does not answer: open "Mirror Addresses" (备用地址), type another node of the main network and click "Add & Check" (添加并检测).

Good to know:

- While "Enable Beta Testing Server" is on, the whole server section is hidden and every request goes to `http://127.0.0.1:9876`. Switch it off.
- With a primary of your own the extension no longer follows its built-in official list; it uses only your primary and mirrors. "Reset" (重置) goes back.
- **All nodes in one go**: paste `https://bsb-mesh01.mumudada.xyz/api/mirror/nodes` into the box at the top of "Server Connection", click "Load / Import" (读取/导入), tick the nodes and click "Authorize & Apply" (授权并应用). Their code has this since 2026-12-17; the released 0.25.2 of 2026-12-15 does not take such an address yet. Importing like this **replaces** the list of mirrors you had.

### 小电视空降助手 (hanydd/BilibiliSponsorBlock, 0.18.0)

The project has stopped and its own servers are gone, so it only works with another address. The same place as above: 选项 → 其他 → 服务器连接 → 主站, type `https://bsb-mesh01.mumudada.xyz`, click 保存. This version cannot import a list of nodes.

### PiliPlus

1. The gear icon (设置) at the top right of the 「我的」 page → 「其它设置」.
2. Switch on 「空降助手」 and tap it.
3. Tap 「服务器地址」, type `https://bsb-mesh01.mumudada.xyz`, tap 「确定」.
4. 「服务器状态」 should say 「正常」 (tap it to check again).

PiliPlus saves the text exactly as typed: no spaces before or after. It takes effect at once.

### BiliPai

1. Settings → "Plugins (Beta)" (插件中心) → "SponsorBlock" (空降助手): enable the plugin.
2. Under "data source and local engine" (数据来源与本地引擎), choose a source that includes the remote server (with "local engine only" the next setting is hidden).
3. Tap "Community Server" (社区服务器), choose "Custom server" (自定义服务器), type `https://bsb-mesh01.mumudada.xyz/api` as "API URL" (API 地址) and tap "Save". `https://bsb-mesh01.mumudada.xyz` works too: BiliPai adds `/api` itself.

With a custom server BiliPai uses only that address and no longer falls back to its built-in backup server.

### Clients that cannot be pointed at a node

- **bilibili-linux**: the address `https://bsbsb.top/api` is built into the program (and that service has stopped).
- **pilipala, BiliRoamingX, bv**: no SponsorBlock feature in their source.
- **BiliRoaming, BBLL**: no source available, so unknown.

## YouTube

These clients are for YouTube only. The main network's nodes serve YouTube segments as well.

### SponsorBlock (browser extension)

The extension's options → "advanced" tab → the server address field: type `https://bsb-mesh01.mumudada.xyz` and save. The field is hidden while the testing-server switch is on.

### FreeTube

Settings → "SponsorBlock" → switch on "Enable SponsorBlock", type `https://bsb-mesh01.mumudada.xyz` into the address field below it ("SponsorBlock API Url"), then click outside the field to save. A `/` or `/api` at the end is removed by FreeTube itself. FreeTube's DeArrow titles use the same address.

### ReVanced Extended

ReVanced settings → "SponsorBlock" → "General" → "Change API URL", type `https://bsb-mesh01.mumudada.xyz`, OK. Only the root address is accepted: with a `/` or `/api` at the end it says "API URL is invalid."

### yt-dlp

```bash
yt-dlp --sponsorblock-mark all --sponsorblock-api https://bsb-mesh01.mumudada.xyz <video URL>
```

`--sponsorblock-api` counts only together with `--sponsorblock-mark` or `--sponsorblock-remove`, and only for YouTube videos.

### mpv (po5/mpv_sponsorblock)

In mpv's configuration folder, `script-opts/sponsorblock.conf`:

```
server_address=https://bsb-mesh01.mumudada.xyz
```

No `/` at the end. mpv reads the file when it starts.

### iSponsorBlockTV

Run `iSponsorBlockTV setup` and set "SponsorBlock API URL" to `https://bsb-mesh01.mumudada.xyz/api/`, or set `sponsorblock_api_url` in `config.json` in its data folder. The value **must end in `/api/`**: without the last `/` the addresses it builds are wrong. Restart it afterwards.

### Kodi (script.service.sponsorblock)

The setting is only shown at the "Expert" settings level: "API" → "Server Domain". Type only the host, `bsb-mesh01.mumudada.xyz`, without `https://` and without a path. It takes effect at once.

### Tubular

Settings → "SponsorBlock" → switch on "Enable SponsorBlock" → "API Url". Its default is `https://sponsor.ajay.app/api/`, so it probably wants `https://bsb-mesh01.mumudada.xyz/api/`. The code that builds its addresses is in another repository and was not checked.

### Clients that cannot be pointed at a node

- **LibreTube**: the address `https://sponsor.ajay.app` is built into the program.
- **SmartTube**: only a switch "Use alternative server", no address field.
- **PipePipe**: segments are read from `https://sponsor.ajay.app/api/`, built in.

## Banned or limited: whom to ask

Bans are decided by a network's anchor nodes together and limits are each node's own setting, so appeals go to those operators, not to the authors of a client or of the node program. Where an operator published a contact, it is on the Governance page of any node's console (on the anchor cards) and on that node's own page; clients find it as `contact` of the nodes in `GET /mesh/v1/nodes`. Publishing one is up to the operator; when none of a network's anchor nodes does, the Governance page says that there is no way to appeal for now.

## Sources

The source versions this page was checked against. Menu names may change when a client is updated.

| Client | Repository | Commit (date) |
|---|---|---|
| BiliFlashDrop / 我将如闪电般空降 | BilibiliSponsorBlock/plugin | `47c1c711` (2026-12-19); the released 0.25.2 is `7ce449fb` |
| 小电视空降助手 | hanydd/BilibiliSponsorBlock | 0.18.0, `97899fd4` (2026-11-28) |
| PiliPlus | bggRGjQaUbCoE/PiliPlus | `b361d3e` (2026-12-16) |
| BiliPai | jay3-yy/BiliPai | `a6fabf8` (2026-12-17) |
| bilibili-linux | msojocs/bilibili-linux | `33d2af8` (2026-12-17) |
| SponsorBlock | ajayyy/SponsorBlock | `822f9d04` (2026-12-19, 6.1.7) |
| FreeTube | FreeTubeApp/FreeTube | `dbe4b91` (2026-12-17) |
| ReVanced Extended | inotia00/revanced-patches | `54ce1d4` (2026-03-10) |
| yt-dlp | yt-dlp/yt-dlp | `484e9d2` (2026-12-14) |
| mpv_sponsorblock | po5/mpv_sponsorblock | `7785c14` (2023-01-30) |
| iSponsorBlockTV | dmunozv04/iSponsorBlockTV | `ecc2ed0` (2026-11-27) |
| Kodi add-on | siku2/script.service.sponsorblock | `68bc6a7` (2026-08-19) |
| Tubular | polymorphicshade/Tubular | `e2ca29f` (2026-07-06) |
| LibreTube | libre-tube/LibreTube | `fdaac35` (2026-12-16) |
| SmartTube | yuliskov/SmartTube | `03e17e3` (2026-12-19) |
| PipePipe | InfinityLoop1308/PipePipeExtractor | `81fe8ef` (2026-12-15) |
