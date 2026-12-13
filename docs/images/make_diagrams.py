#!/usr/bin/env python3
"""Draws the diagrams of docs/GOVERNANCE.md as SVG files (standard library only).

    python3 docs/images/make_diagrams.py        # rewrites docs/images/*.svg

The diagrams are plain SVG with text, so they can also be edited by hand; this script only keeps
them consistent. Change the texts here when the rules change.
"""
import os
from xml.sax.saxutils import escape

OUT = os.path.dirname(os.path.abspath(__file__))
FONT = "-apple-system, 'PingFang SC', 'Microsoft YaHei', 'Noto Sans CJK SC', 'Noto Sans SC', 'Source Han Sans SC', sans-serif"

INK, MUTED, LINE = "#1f2937", "#6b7280", "#9ca3af"
PAPER, PANEL, PANEL_EDGE = "#ffffff", "#f3f4f6", "#d1d5db"
BLUE, BLUE_BG = "#2563eb", "#dbeafe"          # community nodes, records
AMBER, AMBER_BG = "#b45309", "#fef3c7"        # anchor nodes
VIOLET, VIOLET_BG = "#6d28d9", "#ede9fe"      # the genesis key
GREEN, GREEN_BG = "#047857", "#d1fae5"        # results
RED, RED_BG = "#b91c1c", "#fee2e2"            # trouble


class Svg:
    def __init__(self, w, h, title):
        self.w, self.h, self.title, self.items = w, h, title, []

    def add(self, s):
        self.items.append(s)

    def rect(self, x, y, w, h, fill=PANEL, stroke=PANEL_EDGE, rx=10, sw=1.5, dash=None):
        d = f' stroke-dasharray="{dash}"' if dash else ""
        self.add(f'<rect x="{x}" y="{y}" width="{w}" height="{h}" rx="{rx}" fill="{fill}" stroke="{stroke}" stroke-width="{sw}"{d}/>')

    def circle(self, cx, cy, r, fill, stroke, sw=2):
        self.add(f'<circle cx="{cx}" cy="{cy}" r="{r}" fill="{fill}" stroke="{stroke}" stroke-width="{sw}"/>')

    def text(self, x, y, s, size=16, fill=INK, weight="normal", anchor="middle"):
        self.add(f'<text x="{x}" y="{y}" font-size="{size}" fill="{fill}" font-weight="{weight}" text-anchor="{anchor}">{escape(s)}</text>')

    def lines(self, x, y, rows, size=15, fill=INK, weight="normal", anchor="middle", gap=None):
        gap = gap or round(size * 1.45)
        for i, row in enumerate(rows):
            self.text(x, y + i * gap, row, size, fill, weight, anchor)

    def line(self, x1, y1, x2, y2, stroke=LINE, sw=2, dash=None):
        d = f' stroke-dasharray="{dash}"' if dash else ""
        self.add(f'<line x1="{x1}" y1="{y1}" x2="{x2}" y2="{y2}" stroke="{stroke}" stroke-width="{sw}"{d}/>')

    def arrow(self, x1, y1, x2, y2, stroke=MUTED, sw=2, dash=None, marker="arrow"):
        d = f' stroke-dasharray="{dash}"' if dash else ""
        self.add(f'<line x1="{x1}" y1="{y1}" x2="{x2}" y2="{y2}" stroke="{stroke}" stroke-width="{sw}"{d} marker-end="url(#{marker})"/>')

    def box(self, x, y, w, h, rows, fill=PANEL, stroke=PANEL_EDGE, size=15, color=INK, weight="normal", rx=10):
        """A rounded box with centred lines of text."""
        self.rect(x, y, w, h, fill, stroke, rx)
        gap = round(size * 1.45)
        top = y + h / 2 - (len(rows) - 1) * gap / 2 + size * 0.36
        for i, row in enumerate(rows):
            self.text(x + w / 2, round(top + i * gap, 1), row, size, color, weight if i == 0 else "normal")

    def save(self, name):
        head = (
            f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {self.w} {self.h}" width="{self.w}" height="{self.h}" '
            f'font-family="{FONT}" role="img" aria-label="{escape(self.title)}">\n'
            f"<title>{escape(self.title)}</title>\n"
            "<defs>\n"
            + "".join(
                f'<marker id="{mid}" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse">'
                f'<path d="M0,0 L10,5 L0,10 z" fill="{col}"/></marker>\n'
                for mid, col in [("arrow", MUTED), ("arrow-violet", VIOLET), ("arrow-amber", AMBER), ("arrow-blue", BLUE), ("arrow-green", GREEN), ("arrow-red", RED)]
            )
            + "</defs>\n"
            f'<rect x="0" y="0" width="{self.w}" height="{self.h}" rx="14" fill="{PAPER}" stroke="{PANEL_EDGE}"/>\n'
        )
        with open(os.path.join(OUT, name), "w", encoding="utf-8") as f:
            f.write(head + "\n".join(self.items) + "\n</svg>\n")


def node(s, cx, cy, label, anchor=False, r=26):
    if anchor:
        s.circle(cx, cy, r, AMBER_BG, AMBER, 3)
        s.text(cx, cy + 6, "锚", 17, AMBER, "bold")
    else:
        s.circle(cx, cy, r, BLUE_BG, BLUE, 2)
    if label:
        s.text(cx, cy + r + 20, label, 13, MUTED)


def overview():
    s = Svg(960, 500, "网络里的三种角色")
    s.text(480, 40, "谁在网络里，各自做什么", 22, INK, "bold")

    # users
    s.box(24, 150, 160, 120, ["用户", "浏览器插件 / 客户端", "提交片段、投票"], BLUE_BG, BLUE, 14, weight="bold")
    s.arrow(184, 210, 268, 210, BLUE, 2, marker="arrow-blue")
    s.text(224, 198, "连任一节点", 12, MUTED)

    # the mesh of nodes
    s.rect(270, 80, 410, 300, "#fafafa", PANEL_EDGE, 14, 1.5, "6 5")
    s.text(475, 106, "节点（任何人都可以运行）", 15, INK, "bold")
    pts = [(340, 190, False), (430, 150, True), (530, 150, True), (620, 200, False), (560, 300, True), (400, 300, False)]
    links = [(0, 1), (1, 2), (2, 3), (3, 4), (4, 5), (5, 0), (1, 4), (0, 2), (2, 4), (1, 5)]
    for a, b in links:
        s.line(pts[a][0], pts[a][1], pts[b][0], pts[b][1], "#cbd5e1", 1.5)
    for x, y, anc in pts:
        node(s, x, y, "", anc)
    s.text(475, 362, "互相同步，保存同一份记录，按同一套规则算出同样的结果", 13, MUTED)

    # genesis key
    s.box(740, 70, 190, 110, ["创世密钥（母/子证书）", "母证书离线冷存", "平时不出手"], VIOLET_BG, VIOLET, 14, VIOLET, "bold")
    s.arrow(740, 150, 562, 150, VIOLET, 2, "7 5", "arrow-violet")
    s.text(650, 138, "出事时才救火", 12, VIOLET)

    # legend
    y = 410
    s.circle(60, y + 22, 14, BLUE_BG, BLUE, 2)
    s.lines(86, y + 18, ["社区节点", "接收提交、同步、对外服务"], 13, INK, anchor="start", gap=19)
    s.circle(340, y + 22, 14, AMBER_BG, AMBER, 3)
    s.text(340, y + 27, "锚", 11, AMBER, "bold")
    s.lines(366, y + 18, ["锚点节点：说话算数的节点", "隐藏、封禁、统计、独立决议，都由它们共同决定"], 13, INK, anchor="start", gap=19)
    s.rect(660, y + 8, 28, 28, VIOLET_BG, VIOLET, 6)
    s.lines(700, y + 18, ["创世密钥（母/子证书）：最后的保险", "紧急重设锚点名单或规则版本，母证书管理子证书"], 13, INK, anchor="start", gap=19)
    s.save("overview.svg")


def networks():
    s = Svg(960, 480, "一个网络由什么确定；主网和社区自建网络")
    s.text(480, 40, "一个网络由什么确定", 22, INK, "bold")
    items = [
        ("创世数据的指纹", "从哪份历史数据接着往下记", GREEN_BG, GREEN),
        ("创世公钥", "出事时谁能出面纠正", VIOLET_BG, VIOLET),
        ("起始锚点节点", "一开始谁说话算数", AMBER_BG, AMBER),
        ("规则与参数", "怎么计票、投票窗与公示期", BLUE_BG, BLUE),
    ]
    x = 40
    for title, sub, bg, edge in items:
        s.box(x, 70, 200, 78, [title, sub], bg, edge, 15, weight="bold")
        s.arrow(x + 100, 148, 480 + (x + 100 - 480) * 0.25, 196, MUTED, 1.8)
        x += 227
    s.box(330, 198, 300, 56, ["网络编号 network_id（以上内容的哈希）"], PANEL, INK, 15, INK, "bold")
    s.text(480, 280, "编号相同的节点才互相同步；有一项不同，就是另一个互不相干的网络", 14, MUTED)

    # main network vs private network
    s.rect(40, 310, 420, 140, "#fafafa", VIOLET, 14, 2)
    s.text(250, 342, "主网", 18, VIOLET, "bold")
    s.lines(250, 372, ["定义内置在程序里（networks/mainnet.toml）", "创世密钥由项目发起人离线保管", "bsb-mesh init  →  默认加入主网"], 14, INK, gap=26)
    s.rect(500, 310, 420, 140, "#fafafa", BLUE, 14, 2)
    s.text(710, 342, "社区自建网络", 18, BLUE, "bold")
    s.lines(710, 372, ["任何人都可以用自己的创世密钥另建一个", "bsb-mesh init --new-network  →  自建", "bsb-mesh init --network-file 文件  →  加入别人的"], 14, INK, gap=26)
    s.save("networks.svg")


def records():
    s = Svg(960, 450, "一条提交怎样变成全网相同的结果")
    s.text(480, 40, "一条提交怎样变成全网相同的结果", 22, INK, "bold")
    steps = [
        (30, ["1  用户提交或投票", "", "插件发给任意一个节点"], BLUE_BG, BLUE),
        (265, ["2  变成一条签名记录", "", "带混合签名和工作量证明", "谁也改不了、冒充不了"], BLUE_BG, BLUE),
        (500, ["3  节点之间同步", "", "所有节点最终保存", "同一份记录"], PANEL, PANEL_EDGE),
        (735, ["4  各自按同一规则计算", "", "不看自己是谁、不看先后", "同样的记录 → 同样的结果"], GREEN_BG, GREEN),
    ]
    for x, rows, bg, edge in steps:
        s.box(x, 80, 195, 150, rows, bg, edge, 14, weight="bold")
    for x in (225, 460, 695):
        s.arrow(x + 2, 155, x + 38, 155, MUTED, 2.2)

    s.rect(30, 268, 900, 152, "#fafafa", PANEL_EDGE, 12)
    s.text(60, 300, "为什么可以相信结果", 16, INK, "bold", "start")
    s.lines(60, 330, [
        "· 规则是公开的：票怎么算、谁的话算数，都写在 docs/ANCHORS.md，任何人都可以重算核验。",
        "· 每个节点公开五项一致性指纹：创世 genesis_hash、事件 events_root_xor、跳过 stats_root_hash、",
        "  节点普查 nodes_root_hash、展示名 profiles_root_hash（及 chain_digest），SQLite / PG 逐字节一致。",
        "· 节点没有“自己说了算”的地方：本地配置只决定门口收不收、跑多快，不改变共识计算结果。",
    ], 13.5, INK, anchor="start", gap=25)
    s.save("records.svg")


def powers():
    s = Svg(960, 560, "谁能决定什么")
    s.text(480, 40, "谁能决定什么", 22, INK, "bold")
    rows = [
        (VIOLET_BG, VIOLET, "创世密钥（母/子证书）", "紧急重设锚点名单或升级网内规则，立即生效；母证书签发/吊销子证书",
         "平时不出手。锚点节点串通、僵住、密钥被盗时才用。每次使用全网可见。"),
        (AMBER_BG, AMBER, "法定多数的锚点节点", "通过独立决议改锚点名单或升级网内规则（锚点亦可单方自主退位）",
         "任一锚点可发起独立决议（默认 7 天、可设 3–30 天表决期，并行互不阻塞）；达标（3 节点 2/3，4+ 超 2/3）进 3 天公示期。"),
        (AMBER_BG, AMBER, "超过一半的锚点节点", "隐藏片段、封禁用户、锁定分类",
         "任何一个锚点节点单独说了不算（只有一个锚点节点的小网络除外）。"),
        (BLUE_BG, BLUE, "锚点节点与绑定桥单位", "投的票按全额计；跳过与节点普查统计只认锚点节点上报",
         "每个锚点节点与其绑定桥合计有上限：要几方都反对，片段才会下线。"),
        (PANEL, PANEL_EDGE, "社区节点与匿名用户", "接收查询、提交片段、投票、参与同步",
         "密钥与桥均可随手生成，所以匿名票合计最多算一票，且不能单独让片段下线或恢复。"),
    ]
    y = 70
    for bg, edge, who, what, note in rows:
        s.rect(40, y, 880, 84, bg, edge, 12)
        s.text(64, y + 34, who, 17, INK, "bold", "start")
        s.text(64, y + 62, note, 13, MUTED, anchor="start")
        s.text(896, y + 34, what, 15, INK, anchor="end")
        y += 94
    s.save("powers.svg")


def listchange():
    s = Svg(960, 580, "锚点名单怎么改（Rule Set 8 独立决议机制）")
    s.text(480, 40, "锚点名单怎么改：独立决议、表决、公示、生效（Rule Set 8）", 21, INK, "bold")
    steps = [
        (["1  发起独立决议", "", "任一锚点提交增减", "council.propose", "表决期 3–30 天（默认 7 天）"], AMBER_BG, AMBER),
        (["2  逐案独立表决", "", "现任锚点按决议 ID", "投赞成 / 反对 / 弃权", "可改票，并行互不阻塞"], AMBER_BG, AMBER),
        (["3  提前结案 / 公示", "", "赞成达标立即进入", "3 天公示期；反对+弃权", "使达标无望立即否决"], PANEL, INK),
        (["4  核对约 1 小时", "", "公示期满锁定撤票", "与过半数置顶节点", "核对决议生效结论"], PANEL, INK),
        (["5  生效，记入档案", "", "新名单立即开始算数", "超时未达标自动过期", "缺席计入履职统计"], GREEN_BG, GREEN),
    ]
    x = 30
    for rows, bg, edge in steps:
        s.box(x, 70, 164, 156, rows, bg, edge, 13.5, weight="bold")
        if x < 760:
            s.arrow(x + 166, 148, x + 182, 148, MUTED, 2.2)
        x += 184

    s.text(480, 266, "表决中途与事后可能发生的三件事", 16, INK, "bold")
    panels = [
        (30, AMBER_BG, AMBER, "表决期与公示期内改票或退位",
         ["赞成达标立即进公示期，公示期内", "赞成者可改票撤回（期满后锁定）。", "锚点单方自主退位直接进公示期", "（保留“最后 1 人禁退”底线）。"]),
        (335, RED_BG, RED, "生效后才冒出旧记录或倒签",
         ["比如很久以后旧密钥被盗，", "或被换下的成员想事后翻案。", "各节点早已记入档案：一律无效，", "并在控制台与状态接口亮出告警。"]),
        (640, VIOLET_BG, VIOLET, "任何时候：创世母/子证书出手",
         ["锚点节点多数串通、名单僵住、", "或密钥大面积被盗时，创世母证书", "或授权子证书签发新纪元任命书，", "立即生效（母证书可吊销子证书）。"]),
    ]
    for x, bg, edge, title, rows in panels:
        s.rect(x, 286, 290, 172, bg, edge, 12)
        s.text(x + 145, 316, title, 15, edge, "bold")
        s.lines(x + 145, 348, rows, 13.5, INK, gap=25)
    s.rect(30, 480, 900, 74, "#fafafa", PANEL_EDGE, 12)
    s.lines(480, 506, [
        "赞成门槛（全体现任锚点）：1 个里 1 个，2 个里 2 个，3 个里 2 个，4 个里 3 个，5 个里 4 个，6 个里 5 个，7 个里 5 个，9 个里 7 个。",
        "不投票与弃权均不缩小分母（计票等同反对），但历史与统计单独记录「弃权」与「超时缺席」，便于社区监督锚点履职率。",
    ], 13, INK, gap=26)
    s.save("listchange.svg")


def newnode():
    s = Svg(960, 470, "新加入的节点怎么知道名单的来历")
    s.text(480, 40, "新加入的节点，怎么知道名单是怎么来的", 22, INK, "bold")
    s.box(30, 110, 200, 130, ["新社区节点", "（或丢了档案的节点）", "", "先不认任何名单", "先不对外提供片段"], BLUE_BG, BLUE, 14, weight="bold")
    s.arrow(232, 175, 318, 175, BLUE, 2, marker="arrow-blue")
    s.text(275, 163, "询问", 12, MUTED)

    s.rect(320, 80, 290, 190, "#fafafa", PANEL_EDGE, 14, 1.5, "6 5")
    s.text(465, 106, "它置顶的几个节点（建议至少 3 个）", 14, INK, "bold")
    for cx in (385, 465, 545):
        node(s, cx, 160, "", True)
    s.lines(465, 220, ["各自回答：每条决议的生效结论", "（纪元编号、已生效的决议链……）"], 13, MUTED, gap=20)

    s.arrow(612, 140, 668, 120, GREEN, 2, marker="arrow-green")
    s.box(670, 70, 260, 96, ["过半数说法一致，而且自己", "手里的签名记录对得上", "→ 采纳，开始服务"], GREEN_BG, GREEN, 14)
    s.arrow(612, 210, 668, 232, RED, 2, marker="arrow-red")
    s.box(670, 186, 260, 96, ["不够过半，或记录对不上", "→ 继续等，不提供片段", "绝不自己猜"], RED_BG, RED, 14)

    s.rect(30, 310, 900, 136, "#fafafa", PANEL_EDGE, 12)
    s.text(60, 342, "为什么要这样", 16, INK, "bold", "start")
    s.lines(60, 372, [
        "· 每条独立决议都是在公示期满当时由各节点记进自己档案（*.council.json）的。后来的节点光看记录",
        "  分不清旧密钥事后伪造的冲突记录哪条在先，所以要问过半数置顶节点，并用签名记录逐条核对。",
        "· 置顶节点请选不同人运营的，至少 3 个。过半数置顶节点一起说谎才可能带偏新节点；已入档的决议谁也改不了。",
    ], 13.5, INK, anchor="start", gap=25)
    s.save("newnode.svg")


if __name__ == "__main__":
    overview()
    networks()
    records()
    powers()
    listchange()
    newnode()
    print("wrote", ", ".join(sorted(f for f in os.listdir(OUT) if f.endswith(".svg"))))
