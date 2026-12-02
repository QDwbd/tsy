# 万物

基于 Cloudflare Workers + D1 + Telegram Bot API 的**万物托管**服务。万物皆可存：图片、视频、音频、录音、扫码照片/语音/视频，一应俱全。

文件上传后通过 Telegram Bot 以 `sendDocument` 发到你的频道/群组，Worker 再经 Telegram CDN 回源对外提供直链。整个服务只有一个文件 [`_worker.js`](./_worker.js)，自带缓存、历史记录、管理后台与二维码功能。

## ✨ 功能特性

- **万物上传**：支持图片（jpg/jpeg/png/gif/webp）、视频（mp4/webm/mov）、音频（mp3/wav/ogg/oga/m4a/aac/flac/opus/weba），单文件 ≤ 20MB。上传时校验扩展名、MIME 类型与文件头（magic bytes）三者是否一致。
- **一码一图**：每次真实上传都会重新发 Telegram、生成一个独立链接，哪怕是同一张图、同一个文件名也不会复用旧链接。SHA-256 只用来记录和拼链接名，不再用于去重。
- **本地缓存**：同一浏览器里重复选同一个文件时，会先命中浏览器 `localStorage` 里的上传记录（最多 100 条），直接复用旧链接并提示“已从缓存中读取数据”，不重新上传。换浏览器、清缓存或扫码上传时都会重新上传、生成新链接。
- **点击录音**：首页一键录音，点开始、再点结束即自动上传，最长 60 秒，太短（< 0.8 秒）会被拒绝。按浏览器支持情况依次选用 `audio/webm;codecs=opus` / `audio/webm` / `audio/mp4` / `audio/ogg`，对应存为 `.weba` / `.m4a` / `.ogg`。
- **粘贴 / 拖拽即传**：支持从剪贴板 `Ctrl+V` 粘贴图片上传，支持多选一次上传多个文件。
- **链接一键复制**：纯链接 / BBCode `[img]` / Markdown `![]()` 三种格式。
- **每日 Bing 背景**：首页自动轮播必应每日壁纸（取最近 5 张，每 5 秒切换一次），取不到时用深色渐变兜底。
- **管理后台**：服务端渲染的媒体画廊，按上传时间倒序分页浏览（默认每页 50 条，`per` 最大 200），图片/视频/音频均可预览；支持全选、批量复制链接、批量删除（单次最多 100 个）。
- **一码一物二维码**：一个二维码对应一份内容（照片/语音/视频），先扫先得，一个码只存一份，扫码即可上传、再扫即可查看。二维码在浏览器端用 `qrcode-generator 1.4.4` 即时生成（纠错级别 H），支持渐变配色、整版多码合成一张大图、单码 900px PNG 下载。
- **缓存与加速**：媒体回源后进 Cloudflare 边缘缓存，`Cache-Control: public, max-age=31536000, immutable`；Telegram `file_path` 在库里缓存 1 小时；Bing 背景缓存 6 小时；直链支持 `Range` 请求，视频/音频可边下边播、拖进度。
- **访问控制**：管理后台、二维码管理、删除接口始终需要 HTTP Basic 认证（`USERNAME` / `PASSWORD`）；公开上传只在 `ENABLE_AUTH=true` 时才要求认证。
- **上传限流**：按 IP + 接口限流，每分钟最多 5 次（首页上传与扫码上传分开计数），超限返回 429。

## 🗺 路由总览

| 方法 | 路径 | 说明 | 是否需要登录 |
|------|------|------|--------------|
| GET/HEAD | `/` | 万物上传首页（选文件 / 粘贴 / 录音） | 仅 `ENABLE_AUTH=true` 时 |
| POST | `/upload` | 上传接口 | 仅 `ENABLE_AUTH=true` 时 |
| GET/HEAD | `/<ADMIN_PATH>` | 媒体管理后台（默认 `/admin`） | 是 |
| POST | `/delete-images` | 批量删除媒体（JSON 数组，≤ 100 个） | 是 |
| GET/HEAD | `/qr` | 二维码管理后台 | 是 |
| GET/HEAD | `/qr/slots` | 列出二维码槽位（`?page=&per=`，默认每页 50） | 是 |
| POST | `/qr/slots` | 生成空白槽位（`{"count": n}`，1–50 个） | 是 |
| DELETE | `/qr/slots/:id` | 删除指定槽位（若已填内容，连同媒体记录一起删） | 是 |
| GET/HEAD | `/q/<id>` | 扫码上传 / 查看页 | 否 |
| POST | `/q/<id>` | 往空白槽位上传一份内容 | 否 |
| GET | `/bing-images` | Bing 背景图代理 | 否 |
| GET/HEAD | 其余路径（如 `/1712345678901-abc123def456-1a2b3c4d.jpg`） | 媒体直链回源 | 否 |

上传成功返回的链接格式为 `https://{DOMAIN}/{时间戳毫秒}-{SHA-256 前 12 位}-{随机 UUID 前 8 位}.{扩展名}`。

---

# 📖 部署教程

## 一、创建 Telegram Bot

1. 在 Telegram 中找到 [@BotFather](https://t.me/BotFather)。
2. 发送 `/newbot` 创建新机器人，按提示设置名称和用户名。
3. 保存拿到的 Bot Token，形如 `123456789:ABCdefGHIjklMNOpqrsTUVwxyz`。

## 二、创建 Telegram 频道或群组

1. 新建一个**频道**（公开/私有均可）或群组。
2. 把上面创建的 Bot 加进去并设为**管理员**，勾选“发送消息 / 发送文件”权限。
3. 拿到频道/群组 ID，例如 `-100xxxxxxxxxx`（私有频道可借助 [@userinfobot](https://t.me/userinfobot) 等方式查看）。

## 三、创建 D1 数据库

在 Cloudflare 控制台进入 **Workers & Pages → D1**，新建一个数据库。首次请求时 Worker 会自动建表并补列、建索引，一般不需要手动执行 SQL；如果想手动建表，用下面这份与代码一致的完整结构：

```sql
CREATE TABLE IF NOT EXISTS media (
    url TEXT PRIMARY KEY,
    fileId TEXT NOT NULL,
    sha256 TEXT,
    size INTEGER,
    mime TEXT,
    created_at INTEGER,
    file_path TEXT,
    file_path_at INTEGER
);

CREATE TABLE IF NOT EXISTS qr_slots (
    id TEXT PRIMARY KEY,
    url TEXT,
    created_at INTEGER NOT NULL,
    updated_at INTEGER
);

CREATE INDEX IF NOT EXISTS idx_media_created_at ON media(created_at DESC);
CREATE INDEX IF NOT EXISTS idx_qr_slots_created_at ON qr_slots(created_at DESC);
```

> 注意：不要给 `media.sha256` 建唯一索引。代码每次请求都会执行 `DROP INDEX IF EXISTS idx_media_sha256`，因为“一码一图”要求同一张图也能多次入库，唯一索引会拦住第二次上传。

## 四、创建 Worker 并部署代码

本仓库只有一个代码文件 `_worker.js`（无 `wrangler.toml` / `package.json`，无需构建）：

1. 在 Cloudflare 控制台进入 **Workers & Pages → 创建应用程序 → 创建 Worker**。
2. 在 Worker 编辑器中，把本仓库 [`_worker.js`](./_worker.js) 的内容**全部复制**进去覆盖。
3. 保存并部署。

也可以用 Wrangler 部署：自己写一份 `wrangler.toml`，`main = "_worker.js"`，并加一个 `[[d1_databases]]` 绑定（变量名必须是 `DATABASE`），再 `npx wrangler deploy`。

## 五、配置环境变量与绑定

进入 Worker → **设置 → 变量和机密**，添加以下变量：

| 变量名 | 说明 | 必填 | 示例 |
|--------|------|:----:|------|
| `DOMAIN` | 访问域名的主机名，不带协议、不带路径 | 是 | `img.example.com` |
| `TG_BOT_TOKEN` | Telegram Bot Token | 是 | `123456789:ABCdef...` |
| `TG_CHAT_ID` | Telegram 频道/群组 ID | 是 | `-100xxxxxxxxxx` |
| `USERNAME` | 管理员用户名（Basic 认证） | 是 | `admin` |
| `PASSWORD` | 管理员密码（Basic 认证） | 是 | `password123` |
| `ADMIN_PATH` | 管理后台路径（默认 `admin`） | 否 | `admin` |
| `ENABLE_AUTH` | 设为 `true` 后公开上传也需登录 | 否 | `false` |

再进入 Worker → **设置 → 绑定**，添加 **D1 数据库**绑定，**变量名称必须写 `DATABASE`**，选择第三步创建的数据库，保存并重新部署。

> `DATABASE` / `DOMAIN` / `TG_BOT_TOKEN` / `TG_CHAT_ID` 任一缺失时，所有请求都会返回 500 `服务未完成配置，请检查 DATABASE、DOMAIN、TG_BOT_TOKEN、TG_CHAT_ID。`。若 `DOMAIN` 与实际访问域名不一致，生成的链接会不正确。

## 六、绑定自定义域名

1. 进入 Worker → **设置 → 触发器 → 自定义域**（或路由）。
2. 添加你的域名，并做好 DNS 解析。
3. 确保环境变量里的 `DOMAIN` 与它一致，例如自定义域为 `img.example.com`，则 `DOMAIN=img.example.com`。

部署完成后，访问 `https://你的域名/` 即可使用；访问 `https://你的域名/admin`（默认）进入管理后台。

---

# 🛠 功能使用教程

## 1. 上传万物

- 进入首页 `/`，点击选择框或把文件拖进来；支持**多选**一次上传多个。
- 也可以直接在页面内按 `Ctrl+V` 粘贴剪贴板里的图片。
- 上传成功后，链接会以空行分隔显示在文本框里，可点按钮按纯链接 / BBCode / Markdown 格式一键复制。
- 上传失败时页面会直接显示服务端返回的原因，常见原因见下方 FAQ。

### 支持的格式与限制

- 图片：`jpg jpeg png gif webp`
- 视频：`mp4 webm mov`
- 音频：`mp3 wav ogg oga m4a aac flac opus weba`
- 单文件大小限制：**20MB**；每 IP 每分钟最多上传 5 次
- 扩展名、MIME 类型、文件头三者必须一致，否则会报“文件类型与扩展名不匹配”或“文件内容与扩展名不匹配”

## 2. 点击录音（录音上传）

1. 在首页点击麦克风按钮即**开始录音**。
2. 再次点击按钮即**结束**并自动上传语音。
3. 录音最长 60 秒，到时会自动结束上传；短于 0.8 秒会提示“录音太短”。
4. 生成的文件名为 `voice_<时间戳>.<扩展名>`，扫码也能直接播放。

> 录音需要浏览器允许麦克风权限，且必须在 **HTTPS** 下访问（手机扫码打开的页面一般已满足）。

## 3. 历史记录与本地缓存

- 点击右上角时钟图标可查看本机上传历史（`localStorage`，最多 100 条，含时间与文件名），点一条可把它的链接填回文本框。
- 同一浏览器里再次选择同一个文件，会直接从本地缓存取回旧链接并提示“已从缓存中读取数据”，不重新上传、不产生新链接。想为同一张图生成一个新链接时，换个浏览器、清掉浏览器本地存储，或用二维码上传。

## 4. 管理后台

访问 `https://你的域名/<ADMIN_PATH>`（默认 `/admin`），登录后可以：

- 按上传时间倒序、每页 50 条浏览所有已上传的图片/视频/语音（`?page=2&per=100` 可翻页、改每页条数，`per` 最大 200）。
- 点击图片/视频/音频进行选择或取消选择，顶部实时显示已选数量；支持全选。
- 以纯链接 / BBCode / Markdown 格式**批量复制**选中链接。
- **批量删除**选中的媒体（单次最多 100 个）。删除只删 D1 里的记录和边缘缓存，不会删除 Telegram 频道里的原消息；删除后直链访问会返回 404。

## 5. 一码一物（二维码照片/语音/视频）

- **管理入口** `/qr`（需登录）：输入数量（1–50 个，默认 6）点“批量生成并合成一张大图”，会新建对应数量的空白二维码，并拼到同一张大图里预览；可整版下载打印，也能截图裁剪出单个二维码分发。每个码下方还有 150px 预览、复制链接、900px PNG 下载、删除。
- **扫码上传/查看页** `/q/<id>`（公开，无需登录）：别人扫码即可上传或查看。

**完整流程**

1. 打开 `/qr` → 输入要生成的数量 → 点“批量生成并合成一张大图”。
2. 把空白二维码截图/裁剪发给人，或贴出来让别人扫。
3. 对方扫码后选择照片/视频/音频，或点“点击录音”录音上传（先扫先得，一个码只存一份；已被占用的码再次上传会报“该二维码已经对应了一个内容了，不能再次上传。”）。
4. 上传成功后，任何人再扫同一码即可查看这份内容；可点“打开原文件”保存。
5. 在 `/qr` 里删除一个已填内容的码，会连同它对应的媒体记录一起删除。

> 安全提示：`/qr` 管理入口需要登录，请勿把管理地址随意公开；空白码一旦公开，任何人都能“先扫先得”，请在确认收到前不要随意张贴空白码。

---

# ❓ 常见问题（FAQ）

- **上传提示“仅支持图片、视频或音频格式的文件。”** → 文件的 MIME 类型不在图片/视频/音频范围内，请确认格式属于上表。
- **提示“文件必须≤20MB”** → 单文件不能超过 20MB（录音同理）。
- **提示“文件类型/内容与扩展名不匹配”** → 文件扩展名、MIME 类型、文件头三者对不上，例如把 `.png` 改名为 `.jpg`，或实际内容不是该格式。
- **提示“上传过于频繁，请稍后再试”** → 该 IP 在 1 分钟内已上传 5 次（首页上传与扫码上传分开计数），等一分钟再试。
- **提示“上传到 Telegram 失败，请稍后重试”** → Worker 调 Telegram `sendDocument` 失败，请检查 `TG_BOT_TOKEN` / `TG_CHAT_ID` 是否正确、Bot 是否为频道/群组管理员。
- **访问资源 404（“资源不存在”）** → 该链接不在 `media` 表里，可能是被删除或数据未写入，重新上传即可。
- **二维码页面报数据库错误** → 多半是 `qr_slots` 表未创建；首次请求会自动建表，确认 D1 绑定变量名是 `DATABASE` 且已重新部署。
- **页面不显示二维码** → 浏览器拦截了 cdnjs 的 `qrcode-generator` 脚本或无法访问 `cdnjs.cloudflare.com`，换网络/浏览器重试。
- **同一张图上传两次，得到的是同一个链接？** → 先看是不是同一浏览器命中了本地缓存（见“历史记录与本地缓存”一节）；服务端每次真实上传都会生成独立链接。
- **如何限制别人随意上传？** → 把环境变量 `ENABLE_AUTH` 设为 `true`，公开上传也需要登录。

---

# ⚠️ 已知限制

- **中文域名二维码**：二维码按 `qrcode-generator` 默认字节模式生成，中文域名 URL 扫码后可能解码乱码；且微信本身不支持中文域名，在微信内可能完全打不开。建议二维码使用 ASCII 或 Punycode 域名。
- **管理后台删图不释放二维码槽位**：在管理后台删除媒体只删 `media` 记录，对应二维码槽位的 `url` 不会被清空，扫那个码仍会指向已删除的链接（打开 404）。要彻底清理请在 `/qr` 里删除对应槽位。
- **删除不删 Telegram 原文件**：管理后台删除、删除二维码槽位都只删 D1 记录和边缘缓存，Telegram 频道/群组里的原消息仍在。
- **限流是单实例内存计数**：上传限流存在 Worker 实例内存里，不跨实例共享，并发量大时同一 IP 可能在不同实例上各有计数。

---

> 本项目只是把 Cloudflare Workers / D1 / Telegram 组合起来做成“万物托管”，请遵守 Telegram 与 Cloudflare 的服务条款，勿上传违规内容。
