"""What ``boundkeep app`` and the web console say in the terminal, in Chinese and in English (spec
§11 "语言", revision 75). Standard library only.

One table, so that a test can check that nothing is missing in a language and that both have the
same placeholders. Not translated: commands, paths, rule ids, what another command prints, and the
answers themselves (``yes``, the codes). Reasons that the daemon and the console hand around are
English sentences; ``Say.phrase`` finds the translation of the known ones in the page's own table
(``web/static/text.json``), so that the page and the terminal say the same.
"""

from __future__ import annotations

import ctypes
import functools
import json
import os
import re
import sys
from typing import Final, Literal, cast

Lang = Literal["zh", "en"]
LANGS: Final = ("zh", "en")
_CHINESE: Final = 0x04  # the primary language id of every kind of Chinese

TEXT: Final[dict[str, dict[str, str]]] = {
    # -- refusals
    "windows-only": {
        "en": "boundkeep app works on Windows only for now. Elsewhere run 'boundkeep serve' in one "
        "terminal and 'boundkeep web --control' in another.",
        "zh": "boundkeep app 目前只能在 Windows 上用。别的系统请在一个终端里运行 'boundkeep serve'，"
        "在另一个终端里运行 'boundkeep web --control'。",
    },
    "in-claude-code": {
        "en": "boundkeep app: refused inside a process Claude Code started ({marker} is set): it "
        "answers questions and changes the policy, so it is a command for you, in your own "
        "terminal.",
        "zh": "boundkeep app：在 Claude Code 启动的进程里拒绝运行（环境里有 {marker}）。它能回答询问、"
        "改动策略，所以只给你自己用，请在你自己的终端里运行。",
    },
    "no-terminal": {
        "en": "boundkeep app: needs an interactive terminal: the codes that the page shows are "
        "typed into it.",
        "zh": "boundkeep app：需要一个能打字的终端，页面上显示的码要打在这里。",
    },
    "no-web": {
        "en": 'The page needs the optional web components: pip install "boundkeep[web]"',
        "zh": '页面需要网页组件，还没有装：pip install "boundkeep[web]"',
    },
    # -- first setup
    "manifest-bad": {
        "en": "The list of boundkeep's installations cannot be read: {error}\nNothing was changed. "
        "'boundkeep doctor' says more; after you have looked at the file, 'boundkeep init' with "
        "the options you used before writes it again.",
        "zh": "读不了 boundkeep 的安装记录：{error}\n什么也没有改。运行 'boundkeep doctor' 看详情；"
        "看过那个文件之后，用原来的参数重新运行 'boundkeep init' 会重新写好它。",
    },
    "setup-intro": {
        "en": "boundkeep is not installed yet. A few questions first; nothing is written before "
        "you type 'yes' at the end.",
        "zh": "boundkeep 还没有装到 Claude Code 里。先问几个问题；最后你打 yes 之前，什么都不会写。",
    },
    "setup-scope": {
        "en": "What should boundkeep protect?\n"
        "  1  every folder you open with Claude Code (recommended)\n"
        "  2  one folder only; sessions in other folders have no protection",
        "zh": "要保护哪里？\n"
        "  1  你用 Claude Code 打开的所有文件夹（推荐）\n"
        "  2  只保护一个文件夹，别的文件夹里的会话没有保护",
    },
    "setup-folder": {
        "en": "The full path of that folder: ",
        "zh": "那个文件夹的完整路径：",
    },
    "setup-folder-bad": {
        "en": "That is not the full path of an existing folder.",
        "zh": "这不是一个已有文件夹的完整路径。",
    },
    "setup-folder-home": {
        "en": "The settings of that folder are the ones for every folder; choose 1 for that.",
        "zh": "那个文件夹里的设置就是管所有文件夹的那一份，要那样请选 1。",
    },
    "setup-approval": {
        "en": "May Claude Code's questions also be answered on boundkeep's page?\n"
        "  1  yes (recommended); each time the page is opened it needs a code typed here\n"
        "  2  no, only in Claude Code",
        "zh": "Claude Code 的询问，要不要也能在 boundkeep 的页面上回答？\n"
        "  1  要（推荐）。每次打开页面，都要先在这里打一次码才能回答\n"
        "  2  不要，只在 Claude Code 里回答",
    },
    "setup-mode": {
        "en": "How should it start?\n"
        "  1  only write down what it would stop, and stop nothing (recommended for the first "
        "days)\n"
        "  2  ask and stop from now on",
        "zh": "一开始怎么运行？\n"
        "  1  先只记录会拦什么，不真的拦（推荐，用几天再决定）\n"
        "  2  从现在起就问、就拦",
    },
    "setup-mode-kept": {
        "en": "There is a policy already ({path}); it is kept, with its mode: {mode}.",
        "zh": "已经有一份策略（{path}），照旧用它，模式是 {mode}。",
    },
    "setup-policy-bad": {
        "en": "There is a policy already, and it cannot be loaded: {error}\nNothing was changed. "
        "Correct {path}, or put the default policy in its place with 'boundkeep init "
        "--reset-policy' (a backup is kept).",
        "zh": "已经有一份策略，但是读不了：{error}\n什么也没有改。请改好 {path}，或者运行 "
        "'boundkeep init --reset-policy' 换成默认策略（会留备份）。",
    },
    "setup-choice": {
        "en": "1 or 2 [1]: ",
        "zh": "1 还是 2 [1]：",
    },
    "setup-choice-bad": {
        "en": "Please type 1 or 2.",
        "zh": "请打 1 或 2。",
    },
    "setup-files": {
        "en": "This will be written:\n"
        "  {settings}\n"
        "      boundkeep's hooks are added; everything else in it stays, and a copy is kept\n"
        "  {home}\n"
        "      boundkeep's own folder: the policy ({mode}), the log, the copies",
        "zh": "会写这些：\n"
        "  {settings}\n"
        "      加上 boundkeep 的 hook，里面别的内容不动，并留一份备份\n"
        "  {home}\n"
        "      boundkeep 自己的文件夹：策略（{mode}）、日志、备份",
    },
    "mode-audit-only": {
        "en": "audit-only: it only writes down",
        "zh": "audit-only：只记录，不拦",
    },
    "mode-enforce": {
        "en": "enforce: it asks and stops",
        "zh": "enforce：会问、会拦",
    },
    "setup-yes": {
        "en": "Write it? Type 'yes' to go on: ",
        "zh": "要写吗？打 yes 继续：",
    },
    "setup-none": {
        "en": "Nothing was changed.",
        "zh": "什么也没有改。",
    },
    "setup-failed": {
        "en": "The setup did not finish (see above). The policy is in place, the hooks are not; "
        "run 'boundkeep app' again when the reason is gone.",
        "zh": "设置没有做完（原因在上面）。策略写好了，hook 没有装上；解决之后重新运行 "
        "'boundkeep app'。",
    },
    "setup-done": {
        "en": "The setup is done. Claude Code sessions that are open use it within seconds.",
        "zh": "设置好了。已经开着的 Claude Code 会话几秒之内就会用上。",
    },
    # -- the daemon
    "daemon-there": {
        "en": "Protection: boundkeep is running ({mode}).",
        "zh": "保护：boundkeep 在运行（{mode}）。",
    },
    "daemon-started": {
        "en": "Protection: boundkeep was started in the background ({mode}). It goes on when this "
        "window is closed; 'boundkeep stop' ends it.",
        "zh": "保护：boundkeep 已经在后台启动（{mode}）。关掉这个窗口它也继续运行；要停掉它，运行 "
        "'boundkeep stop'。",
    },
    "daemon-failed": {
        "en": "boundkeep could not be started in the background: it did not answer. The end of "
        "{log}:",
        "zh": "没能在后台启动 boundkeep：它没有应答。{log} 的最后几行：",
    },
    "daemon-failed-note": {
        "en": "Until it runs, every tool call asks for confirmation. 'boundkeep serve' starts it "
        "in a terminal, where you can watch it.",
        "zh": "它没有运行的时候，每个工具调用都会问你。运行 'boundkeep serve' 可以在终端里启动它，"
        "看得到它说什么。",
    },
    "daemon-cannot": {
        "en": "boundkeep could not be started in the background: {error}",
        "zh": "没能在后台启动 boundkeep：{error}",
    },
    # -- the console
    "console-in-use": {
        "en": "Another boundkeep page is open and in use. A new one takes its place, and that one "
        "stops working. Type 'yes' to replace it: ",
        "zh": "已经有一个 boundkeep 页面开着，正在用。打开新的，那一个就作废。要换成新的就打 yes：",
    },
    "console-kept": {
        "en": "The open page stays as it is.",
        "zh": "原来的页面没有动。",
    },
    "no-browser": {
        "en": "Neither Edge nor Chrome was found where they are normally installed, so the page "
        "opens in your default browser.",
        "zh": "在通常的安装位置没有找到 Edge 或 Chrome，改用你的默认浏览器打开页面。",
    },
    "cannot-listen": {
        "en": "The page cannot be served on 127.0.0.1: {error}",
        "zh": "没法在 127.0.0.1 上提供页面：{error}",
    },
    "window-open": {
        "en": "The page opens in a window of its own. Leave this window open: the codes the page "
        "shows are typed here.",
        "zh": "页面会在单独的窗口里打开。这个窗口请留着：页面上显示的码要打在这里。",
    },
    "window-failed": {
        "en": "The browser could not be started: {error}",
        "zh": "没能启动浏览器：{error}",
    },
    "window-none": {
        "en": "Nobody opened the page within a minute, so this ends here. 'boundkeep web "
        "--control' prints a link instead that you can open yourself.",
        "zh": "一分钟之内页面没有打开，到此结束。可以改用 'boundkeep web --control'，它会打印一个链接，"
        "由你自己打开。",
    },
    "protected-still": {
        "en": "Protection goes on in the background.",
        "zh": "保护在后台继续运行。",
    },
    "page-closed": {
        "en": "The page was closed, so this window ends too.",
        "zh": "页面已经关掉，这个窗口也随之结束。",
    },
    "over-replaced": {
        "en": "A new boundkeep page was opened, so this one is over.",
        "zh": "已经打开了新的 boundkeep 页面，这一个作废。",
    },
    "over-silent": {
        "en": "boundkeep in the background had not heard from this window for ten seconds, so "
        "this page is over. Open boundkeep again to go on.",
        "zh": "后台的 boundkeep 十秒没有收到这个窗口的消息，这个页面作废。要接着用请重新打开 boundkeep。",
    },
    "over-unknown": {
        "en": "boundkeep in the background was restarted, so this page is over. Open boundkeep "
        "again to go on.",
        "zh": "后台的 boundkeep 重新启动过，这个页面作废。要接着用请重新打开 boundkeep。",
    },
    "press-enter": {
        "en": "Press Enter to close this window. ",
        "zh": "按回车关掉这个窗口。",
    },
    # -- the console (web --control, and the same one inside app)
    "calls-head": {
        "en": "These calls of browser or desktop tools, or of MCP tools boundkeep does not know, have "
        "not been seen to finish (one that failed, or that you refused, is listed too). One of "
        "them may be a click that still waits for your approval in Claude Code:",
        "zh": "下面这些浏览器类、桌面类工具，或者 boundkeep 不认识的 MCP 工具的调用，还没有看到结束"
        "（失败的、你拒绝过的也列在这里）。其中可能有一次点击，还在 Claude Code 里等你批准：",
    },
    "calls-one": {
        "en": "  {at}  {tool}, session {session}",
        "zh": "  {at}  {tool}，会话 {session}",
    },
    "calls-one-in": {
        "en": "  {at}  {tool}, session {session} in {cwd}",
        "zh": "  {at}  {tool}，会话 {session}，在 {cwd}",
    },
    "calls-more": {
        "en": "  ... and {count} more",
        "zh": "  …还有 {count} 次",
    },
    "calls-lost": {
        "en": "  ... and older ones that are not remembered",
        "zh": "  …还有更早的，没有记住",
    },
    "calls-foot": {
        "en": "Only go on when those sessions are closed, or the calls are over.",
        "zh": "那些会话都关了，或者那些调用都结束了，才往下走。",
    },
    "browser-used": {
        "en": "Since the daemon was started, agents used tools that can act in a browser or on the "
        "desktop (last at {last}): {tools}.",
        "zh": "常驻进程启动以来，agent 用过能操作浏览器或桌面的工具（最近一次在 {last}）：{tools}。",
    },
    "browser-used-link": {
        "en": "What such a tool left in a browser can press the buttons of this console too. Open the "
        "link in a browser that no agent has driven, for example another one than it used.",
        "zh": "这类工具留在浏览器里的东西，也能按这个页面上的按钮。请在 agent 没有操作过的浏览器里打开"
        "链接，比如换一个浏览器。",
    },
    "browser-used-window": {
        "en": "The page opens in a new browser window that they have not seen. But a program that "
        "such a tool started, and that still works the mouse or the keyboard, can press the "
        "buttons there too.",
        "zh": "页面会开在一个全新的浏览器窗口里，它们碰不到。但是这类工具启动的程序如果还在动鼠标或键盘，"
        "照样能按那里的按钮。",
    },
    "running-for-min": {
        "en": "The daemon has been running for {minutes} min; it knows of no tool used before that.",
        "zh": "常驻进程运行了 {minutes} 分钟，在那之前用过什么工具它不知道。",
    },
    "running-for-hours": {
        "en": "The daemon has been running for {hours} h {minutes} min; it knows of no tool used "
        "before that.",
        "zh": "常驻进程运行了 {hours} 小时 {minutes} 分钟，在那之前用过什么工具它不知道。",
    },
    "unknown-used": {
        "en": "Agents used MCP tools that boundkeep does not know or that can use a terminal: "
        "{tools}.",
        "zh": "agent 用过 boundkeep 不认识的、或者能操作终端的 MCP 工具：{tools}。",
    },
    "unknown-used-more": {
        "en": "Agents used MCP tools that boundkeep does not know or that can use a terminal: "
        "{tools} and {more} more.",
        "zh": "agent 用过 boundkeep 不认识的、或者能操作终端的 MCP 工具：{tools}，还有 {more} 个。",
    },
    "unknown-advice": {
        "en": "If one of them can use your browser or desktop, do not type the code: stop this with "
        "Ctrl+C, start it again, and add the tool to web_console.lock_tools in the policy. If it "
        "cannot, web_console.no_lock_tools keeps it from locking the console.",
        "zh": "其中有能操作你的浏览器或桌面的，就不要打这个码：按 Ctrl+C 停掉，重新打开，并把那个工具"
        "加进策略的 web_console.lock_tools。都不能的话，加进 web_console.no_lock_tools，它就不会再把"
        "页面锁上。",
    },
    "locked-for-good": {
        "en": "LOCKED: {why}.\nThis console stays locked. Stop it with Ctrl+C and start it again to "
        "use it.",
        "zh": "已锁死：{why}。\n这个页面不会再解锁。按 Ctrl+C 停掉，重新打开才能接着用。",
    },
    "over": {
        "en": "OVER: {why}. Stop it with Ctrl+C; start it again to use it.",
        "zh": "已作废：{why}。按 Ctrl+C 停掉，重新打开才能接着用。",
    },
    "locked-again": {
        "en": "Locked: {why}. A new code unlocks it again.",
        "zh": "已锁上：{why}。用新的码可以再解锁。",
    },
    "locked-from-page": {
        "en": "Locked from the page. A new code unlocks it again.",
        "zh": "已经从页面上锁上。用新的码可以再解锁。",
    },
    "unlock-asked": {
        "en": "The approval page in your browser asks to be unlocked. Until it is locked again, you "
        "can answer Claude Code's questions there and change the policy (each change with a code of "
        "its own).",
        "zh": "浏览器里的页面要求解锁。解锁之后、重新锁上之前，你可以在页面上回答 Claude Code 的询问，"
        "也可以改策略（每次改动另外要一个码）。",
    },
    "unlock-done": {
        "en": "Unlocked. Browser and desktop tools of any session, and MCP tools that the policy does "
        "not vouch for, lock it again.",
        "zh": "已解锁。任何会话用了浏览器类、桌面类工具，或者策略没有担保的 MCP 工具，都会重新锁上。",
    },
    "code-ask": {
        "en": "To go on, type the {digits}-digit code from the page here and press Enter (good for "
        "{minutes} minutes). If you did not ask for this, do nothing.",
        "zh": "要继续，就把页面上的 {digits} 位码打在这里再按回车（{minutes} 分钟内有效）。"
        "如果不是你要的，什么也不用做。",
    },
    "code-void": {
        "en": "The code is void: {why}.",
        "zh": "这个码作废了：{why}。",
    },
    "code-none": {
        "en": "No code is waiting to be typed.",
        "zh": "现在没有要打的码。",
    },
    "code-yes": {
        "en": "Type yes to go on, anything else to stop.",
        "zh": "打 yes 继续，打别的就停下。",
    },
    "code-not-done": {
        "en": "Not done: {why}.",
        "zh": "没有做：{why}。",
    },
    "code-wrong-one": {
        "en": "That is not the code ({left} more try).",
        "zh": "这个码不对（还可以再试 {left} 次）。",
    },
    "code-wrong": {
        "en": "That is not the code ({left} more tries).",
        "zh": "这个码不对（还可以再试 {left} 次）。",
    },
    "no-user-install": {
        "en": "boundkeep's hooks are not installed for every folder (only 'boundkeep init --scope "
        "user' does that). A session in a folder without them, Claude's browser extension on its "
        "own, or another agent cannot lock this console, and could press its buttons if it drives "
        "your browser. Do not let one do that while this runs.",
        "zh": "boundkeep 的 hook 没有装给所有文件夹（只有 'boundkeep init --scope user' 会那样装）。"
        "没装的文件夹里的会话、单独用的 Claude 浏览器扩展、别的 agent，都锁不住这个页面；它们要是在"
        "操作你的浏览器，就能按页面上的按钮。这个页面开着的时候，不要让它们那样做。",
    },
    "no-user-install-ask": {
        "en": "Start the console anyway?",
        "zh": "仍然要打开吗？",
    },
    "calls-ask": {
        "en": "Are they closed or over?",
        "zh": "它们都关了或者结束了吗？",
    },
    "browser-link-ask": {
        "en": "Will you use such a browser?",
        "zh": "你会用那样的浏览器打开吗？",
    },
    "browser-window-ask": {
        "en": "Is nothing of them still running?",
        "zh": "它们都已经停了，没有还在运行的吗？",
    },
    "type-yes": {
        "en": "{question} Type 'yes' to go on: ",
        "zh": "{question}打 yes 继续：",
    },
    "no-approval-hook": {
        "en": "note: no install has the approval hook, so no questions will reach the page; run "
        "'boundkeep init --web-approval' (with the scope you use) to get them here",
        "zh": "提醒：没有一处安装带着批准用的 hook，所以询问到不了页面；运行 "
        "'boundkeep init --web-approval'（加上你原来的范围选项）就有了",
    },
    "not-started": {
        "en": "{name}: not started",
        "zh": "{name}：没有启动",
    },
    "web-log": {
        "en": "boundkeep web: read-only log viewer for {path}",
        "zh": "boundkeep web：只读的日志查看器，看的是 {path}",
    },
    "web-console": {
        "en": "boundkeep web: console (approvals, policy) and log viewer for {path}",
        "zh": "boundkeep web：控制台（批准、规则）和日志查看器，看的是 {path}",
    },
    "web-link": {
        "en": "open this link once (it works one time): {link}",
        "zh": "打开这个链接（只能用一次）：{link}",
    },
    "web-stop": {
        "en": "stop with Ctrl+C",
        "zh": "按 Ctrl+C 停止",
    },
    "web-open-left-out": {
        "en": "--open left out: the default browser may be the one an agent has driven",
        "zh": "没有照 --open 自动打开：默认浏览器可能就是 agent 操作过的那个",
    },
    # -- the policy editor: what a code is about to write
    "write-add": {
        "en": "The policy editor in your browser asks to add {rules} rule(s) and {tests} test(s) to "
        "{path}:",
        "zh": "浏览器里的规则页面要求把 {rules} 条规则和 {tests} 条测试加进 {path}：",
    },
    "write-allows": {
        "en": "  {rule}: ALLOWED from now on, without a question",
        "zh": "  {rule}：从此直接放行，不再问",
    },
    "write-rewrites": {
        "en": "  and to rewrite the expected verdict of {count} existing test(s), which the new rules "
        "make stricter",
        "zh": "  并改写 {count} 条已有测试的期望，新规则让它们变严了",
    },
    "write-warned": {
        "en": "  The checks gave {count} warning(s); they are on the page.",
        "zh": "  检查给了 {count} 条警告，在页面上。",
    },
    "undo-back": {
        "en": "The policy editor in your browser asks to take back the write of {ts} ({source}):",
        "zh": "浏览器里的规则页面要求撤回 {ts} 的写入（{source}）：",
    },
    "undo-had": {
        "en": "  it added {rules} rule(s) and {tests} test(s)",
        "zh": "  那次加了 {rules} 条规则和 {tests} 条测试",
    },
    "undo-had-rules": {
        "en": "  it added {rules} rule(s) and {tests} test(s); these rules go away:",
        "zh": "  那次加了 {rules} 条规则和 {tests} 条测试，这些规则会去掉：",
    },
    "undo-guard": {
        "en": "  {rule}: stopped or asked about something until now",
        "zh": "  {rule}：到现在为止一直在拦或者问",
    },
    "undo-looser": {
        "en": "  without it, {tests} of the policy's tests and {calls} past call(s) get a looser "
        "verdict",
        "zh": "  去掉之后，策略的 {tests} 条测试和过去的 {calls} 次调用会判得更松",
    },
    # -- the icon
    "icon-made": {
        "en": "Made the icon {path}",
        "zh": "建好了图标 {path}",
    },
    "icon-use": {
        "en": "A double click on it opens boundkeep.",
        "zh": "双击它就能打开 boundkeep。",
    },
    "icon-failed": {
        "en": "No icon was made: {error}",
        "zh": "没有建图标：{error}",
    },
}


def system_language() -> Lang:
    """The display language of Windows: Chinese, or English for every other one."""
    if sys.platform != "win32":
        return "en"
    try:
        found = int(ctypes.WinDLL("kernel32").GetUserDefaultUILanguage())
    except (OSError, AttributeError):
        return "en"
    return "zh" if found & 0x3FF == _CHINESE else "en"


@functools.cache
def _phrases() -> tuple[tuple[re.Pattern[str], str], ...]:
    """The page's table of sentences that are not its own; empty when it cannot be read."""
    path = os.path.join(os.path.dirname(__file__), "web", "static", "text.json")
    try:
        with open(path, encoding="utf-8") as handle:
            entries = json.load(handle)["phrases"]
        return tuple(
            (re.compile(re.sub(r"\\{\d\\}", "(.*)", re.escape(e["en"])), re.DOTALL), e["zh"])
            for e in entries
        )
    except (OSError, ValueError, KeyError, TypeError):
        return ()


class Say:
    """``say(key, **values)``: the text in the chosen language."""

    def __init__(self, lang: str | None = None) -> None:
        self.lang: Lang = cast(Lang, lang) if lang in LANGS else system_language()

    def __call__(self, key: str, **values: object) -> str:
        return TEXT[key][self.lang].format(**values)

    def phrase(self, english: str) -> str:
        """A sentence of the daemon or the console in the chosen language; one that is not in the
        table stays as it is."""
        if self.lang == "en":
            return english
        for pattern, chinese in _phrases():
            found = pattern.fullmatch(english)
            if found is not None:
                return chinese.format(*(self.phrase(part) for part in found.groups()))
        return english
