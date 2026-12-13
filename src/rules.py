from __future__ import annotations

from dataclasses import dataclass

# 7 类核心标注体系定义
LABEL_META: dict[str, dict[str, str | bool]] = {
    "system_core": {
        "zh": "系统核心",
        "color": "#ef4444",
        "cleanup_allowed": False,
        "desc": "Windows 或核心运行环境关键文件，严禁手动删除。",
    },
    "active_app": {
        "zh": "活跃软件/依赖",
        "color": "#64748b",
        "cleanup_allowed": False,
        "desc": "与本机活跃软件或环境变量强关联，建议保留或在软件内清理。",
    },
    "rebuildable_cache": {
        "zh": "可重建缓存",
        "color": "#22c55e",
        "cleanup_allowed": True,
        "desc": "包管理器/软件运行缓存，可安全移入回收站或迁移到数据盘。",
    },
    "orphan_residue": {
        "zh": "疑似卸载残留",
        "color": "#f97316",
        "cleanup_allowed": True,
        "desc": "证据链显示对应软件已卸载或无活跃引用，确认后可批量清理。",
    },
    "installer": {
        "zh": "安装包/下载产物",
        "color": "#eab308",
        "cleanup_allowed": True,
        "desc": "下载的安装程序或大型压缩包，安装/解压完成后通常可清理。",
    },
    "user_asset": {
        "zh": "用户资产(保护)",
        "color": "#3b82f6",
        "cleanup_allowed": False,
        "desc": "用户明确标记为重要的数据/文档，永久免清理保护。",
    },
    "pending": {
        "zh": "待定",
        "color": "#a855f7",
        "cleanup_allowed": False,
        "desc": "随手创建或用途尚不明确的文件，静默托管、绝不误删，待后续确认。",
    },
}


@dataclass(frozen=True)
class SoftwareRule:
    keywords: tuple[str, ...]
    software_name: str
    what_is_it: str
    purpose: str
    default_cache_hint: str
    migration_strategy: str
    risk_level: str  # safe | migrate | caution | forbidden
    default_label: str  # one of LABEL_META keys


# 严禁触碰的系统禁区目录（防误删护栏）
SYSTEM_FORBIDDEN_DIRS: tuple[str, ...] = (
    "c:\\windows",
    "c:\\windows\\winsxs",
    "c:\\windows\\system32",
    "c:\\program files\\windowsapps",
    "c:\\system volume information",
    "c:\\recovery",
    "c:\\boot",
    "c:\\$recycle.bin",
)

# 常见高占用软件的本地零 Token 知识库（含「它是什么 / 有什么用 / 缓存去向 / 迁移建议」）
BUILTIN_SOFTWARE_RULES: tuple[SoftwareRule, ...] = (
    SoftwareRule(
        keywords=("wechat", "weixin", "微信"),
        software_name="微信 (WeChat)",
        what_is_it="微信本地数据与聊天文件目录",
        purpose="保存历史聊天记录、收发的图片/视频/文档以及小程序缓存。",
        default_cache_hint=r"Documents\WeChat Files（动辄数十 GB）",
        migration_strategy="在微信「设置 -> 文件管理 -> 更改」中直接改到数据盘，不要手动剪贴。",
        risk_level="migrate",
        default_label="active_app",
    ),
    SoftwareRule(
        keywords=("qq", "tencent"),
        software_name="QQ / 腾讯系软件",
        what_is_it="QQ 聊天记录与接收文件目录",
        purpose="存放历史消息数据库、群图片缓存和接收的文件。",
        default_cache_hint=r"Documents\Tencent Files 或 AppData\Roaming\Tencent",
        migration_strategy="在软件「设置 -> 文件管理」中修改个人文件夹到数据盘。",
        risk_level="migrate",
        default_label="active_app",
    ),
    SoftwareRule(
        keywords=("docker",),
        software_name="Docker Desktop",
        what_is_it="Docker 镜像与 WSL2 虚拟磁盘",
        purpose="存储容器镜像、卷数据与 Linux 虚拟磁盘（ext4.vhdx），极易膨胀。",
        default_cache_hint=r"AppData\Local\Docker\wsl",
        migration_strategy="在 Docker Desktop「Settings -> Resources -> Disk image location」迁移至数据盘，或执行 docker system prune。",
        risk_level="migrate",
        default_label="rebuildable_cache",
    ),
    SoftwareRule(
        keywords=("conda", "anaconda", "miniconda"),
        software_name="Conda / Anaconda",
        what_is_it="Python Conda 虚拟环境与下载包缓存",
        purpose="存放各项目 Python 环境和下载过的 tar.bz2/conda 安装包缓存。",
        default_cache_hint=r"用户目录 .conda\pkgs 和 envs",
        migration_strategy="通过 .condarc 配置 pkgs_dirs/envs_dirs 指向数据盘，并用 conda clean --all 清理缓存。",
        risk_level="migrate",
        default_label="rebuildable_cache",
    ),
    SoftwareRule(
        keywords=("huggingface", "transformers", "ollama", "lmstudio", "comfyui", "stable-diffusion"),
        software_name="AI 模型与推理工具",
        what_is_it="本地大模型权重与推理缓存",
        purpose="存放下载好的大模型权重文件（单个 4GB~40GB），供本地推理/微调使用。",
        default_cache_hint=r"用户目录 .cache\huggingface 或 .ollama\models",
        migration_strategy="提前配置环境变量 HF_HOME / OLLAMA_MODELS 指向大容量数据盘。",
        risk_level="migrate",
        default_label="rebuildable_cache",
    ),
    SoftwareRule(
        keywords=("npm-cache", "npm", "pnpm", "yarn"),
        software_name="Node.js / 包管理器缓存",
        what_is_it="前端包管理器下载缓存仓库",
        purpose="保存你以前执行 npm/pnpm install 时下载过的压缩包副本。",
        default_cache_hint=r"AppData\Local\npm-cache / pnpm-store / Yarn\Cache",
        migration_strategy="如果你近期不打算离线重装前端依赖，可以直接点「移入回收站」释放空间；不影响任何已装好的项目。",
        risk_level="safe",
        default_label="rebuildable_cache",
    ),
    SoftwareRule(
        keywords=("pip", "uv", "poetry"),
        software_name="Python 包管理器缓存 (pip/uv)",
        what_is_it="Python wheel/源码包下载缓存",
        purpose="保存以前 pip/uv install 下载过的安装包副本，删了不影响已建好的 Python 环境。",
        default_cache_hint=r"AppData\Local\pip\cache 或 AppData\Local\uv\cache",
        migration_strategy="如果你近期不频繁离线重装 Python 库，可以直接点「移入回收站」；高频开发也可以点「迁移」到 D 盘。",
        risk_level="safe",
        default_label="rebuildable_cache",
    ),
    SoftwareRule(
        keywords=(".m2", ".gradle", ".nuget", "maven"),
        software_name="Java / .NET 依赖缓存",
        what_is_it="构建工具本地依赖仓库（Maven / Gradle / NuGet）",
        purpose="存放 IDEA / VS 编译 Java 或 .NET 项目时下载的第三方依赖包。",
        default_cache_hint=r"用户目录 .m2 / .gradle / .nuget",
        migration_strategy="如果你近期不再使用 IDEA / VS 开发 Java 或 .NET 项目，可以直接移入回收站；若每天仍在写代码，建议点「迁移」挪到 D 盘。",
        risk_level="migrate",
        default_label="rebuildable_cache",
    ),
    SoftwareRule(
        keywords=("jetbrains", "pycharm", "idea", "webstorm", "clion", "goland"),
        software_name="JetBrains IDE",
        what_is_it="JetBrains IDE 索引缓存或项目工程目录",
        purpose="加速代码补全与索引检索（或存放用户代码工程，清理前注意区分 IdeaProjects 与 AppData 缓存）。",
        default_cache_hint=r"AppData\Local\JetBrains",
        migration_strategy="AppData 下的旧版本缓存可安全清理；代码工程目录（如 IdeaProjects）属于用户资产请保留或整体挪盘。",
        risk_level="migrate",
        default_label="active_app",
    ),
    SoftwareRule(
        keywords=("vscode", "code", "cursor", "antigravity", "codex", "workbuddy"),
        software_name="代码编辑器 / AI 编程工具",
        what_is_it="编辑器配置、扩展插件与运行缓存",
        purpose="保存编辑器插件、对话历史、索引缓存与更新包。",
        default_cache_hint=r"AppData\Roaming\Code 或用户目录扩展缓存",
        migration_strategy="仅清理 CachedData/updater 等缓存子目录，勿删整个配置目录。",
        risk_level="caution",
        default_label="active_app",
    ),
    SoftwareRule(
        keywords=("steam", "epic", "ubisoft", "battlenet", "riot"),
        software_name="游戏平台",
        what_is_it="游戏平台客户端、着色器缓存或存档",
        purpose="保存游戏库索引、显卡着色器缓存及本地存档。",
        default_cache_hint=r"Steam 库目录、着色器缓存及 AppData 存档",
        migration_strategy="游戏本体在平台设置中新增数据盘库目录；存档切勿误删。",
        risk_level="caution",
        default_label="active_app",
    ),
    SoftwareRule(
        keywords=("adobe", "premiere", "aftereffects", "photoshop", "davinci", "jianying", "capcut"),
        software_name="音视频/设计软件",
        what_is_it="媒体预览缓存、暂存盘或剪辑草稿",
        purpose="存放视频渲染预览、代理文件和波形缓存，极易占满 C 盘。",
        default_cache_hint=r"AppData\Roaming\Adobe\Common\Media Cache 或剪映草稿目录",
        migration_strategy="在软件首选项中将媒体缓存/暂存盘/草稿路径改到高速数据盘。",
        risk_level="migrate",
        default_label="rebuildable_cache",
    ),
    SoftwareRule(
        keywords=("chrome", "edge", "firefox", "brave", "google"),
        software_name="浏览器",
        what_is_it="浏览器用户配置、登录态、书签与网页缓存",
        purpose="保存账号登录信息、书签、扩展以及网页图片/视频缓存。",
        default_cache_hint=r"AppData\Local\<Browser>\User Data\Default\Cache",
        migration_strategy="建议在浏览器设置中清理缓存，切勿直接删除整个 User Data 目录。",
        risk_level="caution",
        default_label="active_app",
    ),
    SoftwareRule(
        keywords=("temp", "tmp", "crashdumps", "squirreltemp"),
        software_name="临时文件 / 崩溃转储",
        what_is_it="系统或软件运行产生的临时文件与崩溃日志",
        purpose="仅在程序运行或排查崩溃时临时使用，过后无保留价值。",
        default_cache_hint=r"AppData\Local\Temp 或 CrashDumps",
        migration_strategy="可安全移入回收站清理（自动跳过正在占用的文件）。",
        risk_level="safe",
        default_label="rebuildable_cache",
    ),
)


# 任意盘符（A:~Z:）根目录下的受保护系统目录，全部锁死防误删
ANY_DRIVE_FORBIDDEN_ROOT_DIRS: frozenset[str] = frozenset(
    {
        "windows",
        "system volume information",
        "$recycle.bin",
        "recovery",
        "boot",
        "windowsapps",
        "config.msi",
        "msocache",
        "wpsystem",
        "wudownloadcache",
    }
)

# 任意盘符根目录下的受保护隐藏系统文件（严禁删除）
SYSTEM_FORBIDDEN_FILENAMES: frozenset[str] = frozenset(
    {
        "pagefile.sys",
        "hiberfil.sys",
        "swapfile.sys",
        "dumpstack.log",
        "dumpstack.log.tmp",
        "bootmgr",
        "bootnxt",
    }
)


def is_forbidden_path(path: str) -> bool:
    norm = path.strip().lower().rstrip("\\")
    for forbidden in SYSTEM_FORBIDDEN_DIRS:
        if norm == forbidden or norm.startswith(forbidden + "\\"):
            return True
    parts = norm.split("\\")
    if len(parts) >= 2 and parts[1] in ANY_DRIVE_FORBIDDEN_ROOT_DIRS:
        return True
    if len(parts) == 2 and parts[1] in SYSTEM_FORBIDDEN_FILENAMES:
        return True
    if len(parts) >= 3 and parts[1] == "program files" and parts[2] == "windowsapps":
        return True
    return False


def match_builtin_rule(text: str) -> SoftwareRule | None:
    lowered = text.lower()
    for rule in BUILTIN_SOFTWARE_RULES:
        if any(kw in lowered for kw in rule.keywords):
            return rule
    return None
