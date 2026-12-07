/**
 * 管理员判定与非提权约束。
 *
 * 设计上的硬规则：**插件自己绝不尝试提权**。Windows 的 UAC 需要用户在安全桌面
 * 自己确认，macOS 的 sudo 需要终端里输密码——两者插件都无法在不打断用户的
 * 前提下完成，所以「没权限」只能是一个被显示出来的状态，不能是一个弹窗。
 *
 * macOS 上的例外是**用户事先显式授权**：priv/install.sh 会装一个只做「改写
 * hosts 标记段」这一件事的助手，并在 sudoers 里给它一条无参数限制的 NOPASSWD。
 * 这仍然是「用户自己决定给的权限」，插件只是使用它，不存在插件偷偷提权。
 *
 * @module @local/dsh-cfpin/lib/admin
 */

import fs from 'node:fs'
import { execFileSync } from 'node:child_process'

/** 提权助手的固定路径。与 priv/install.sh 里的 HELPER_DST 必须一致。 */
export const HELPER_PATH = '/usr/local/libexec/cf-pin-apply'

/**
 * sudo 的绝对路径。
 *
 * 不用 `'sudo'` 靠 PATH 解析：宿主进程的 PATH 取决于它是怎么被启动的
 * （GUI 启动常常只有很窄的 PATH），而这里的失败会被静默解释成「没有权限」，
 * 排错时极难定位。同时绝对路径也避免了 PATH 被注入时执行到伪造的 sudo。
 */
export const SUDO_PATH = '/usr/bin/sudo'

/** 缓存：权限在一次进程生命周期内不会变。按路径缓存，因为测试会换文件。 */
let cached = null
/** @type {string | null} */
let cachedFor = null
/** 助手可用性单独缓存：它是另一件事实，不该混进「文件可写」。 */
let helperCached = null
/**
 * 助手判定的时间戳。
 *
 * 与「文件可写」不同，助手是**用户随时可能装上或卸掉**的外部状态：
 * 装完就永久缓存 false，用户不得不重启 DSH 才能生效，而界面上没有任何提示。
 * 所以「不可用」只缓存一小段时间，「可用」才长期缓存（它不会自己变没用）。
 */
let helperCheckedAt = 0
/** 「不可用」的重新探测间隔。够短（装完很快生效），又不会每次快照都去敲 sudo。 */
const HELPER_RECHECK_MS = 30_000

/**
 * 当前进程是否具备写 hosts 的权限。
 *
 * Windows 上没有 `os.geteuid()`，可用手段是 `net session`（需要管理员才成功）
 * 或读令牌。这里用 `net session`：它由系统自带、无副作用、失败快。
 *
 * POSIX（macOS / Linux）上写 /etc/hosts 需要 root，但**权限来源不止 root**：
 * 文件属主被改过、或管理员用 ACL 放行时，普通用户也能写。所以这里判定的是
 * 「这个文件现在能不能写」，而不是「我是不是 root」——前者才是写盘真正需要的
 * 条件，后者只是它在默认安装下的常见等价物。
 *
 * @param {string} [file] hosts 路径；省略时按平台默认路径判断。
 * @returns {boolean}
 */
export function isAdmin(file = defaultHostsFile()) {
  if (cached !== null && cachedFor === file) return cached
  cachedFor = file
  if (process.platform !== 'win32') {
    try {
      fs.accessSync(file, fs.constants.W_OK)
      cached = true
    } catch {
      cached = false
    }
    return cached
  }
  try {
    execFileSync('net', ['session'], { stdio: 'ignore', windowsHide: true, timeout: 5_000 })
    cached = true
  } catch {
    cached = false
  }
  return cached
}

/**
 * 与 hosts.js 的 hostsPath 同源的默认路径。
 *
 * 这里不 import hosts.js：admin 是 hosts 的下游判断，反向依赖会让
 * 「权限判断」依赖「读写实现」，而那两层正是要分别测试的。
 *
 * @returns {string}
 */
function defaultHostsFile() {
  if (process.platform !== 'win32') return '/etc/hosts'
  const root = process.env.SystemRoot ?? 'C:\\Windows'
  return `${root}\\System32\\drivers\\etc\\hosts`
}

/**
 * 提权助手是否可用（由用户执行 priv/install.sh 装好后才为真）。
 *
 * 判据有三条，缺一不可：
 *   1. 助手文件存在且可执行；
 *   2. 属主是 root，且同组 / 其他人不可写 —— 否则「sudo 放行一个可被用户替换的
 *      脚本」等于直接给 root，这条比放行本身更重要；
 *   3. `sudo -n -l <helper>` 确认当前用户对它确实有免密权限。
 *
 * 只做检查，不执行任何写入。
 *
 * 缓存策略：判定为 true 后长期缓存（助手不会自己失效）；判定为 false 时
 * 每 HELPER_RECHECK_MS 重探一次，这样用户装完 priv/install.sh 后不必重启 DSH。
 * 快照接口会被频繁调用，所以这个间隔不能太小。
 *
 * @param {string} [helper] 助手路径；测试可覆盖。
 * @returns {boolean}
 */
export function helperAvailable(helper = HELPER_PATH) {
  const now = Date.now()
  if (helperCached === true) return true
  if (helperCached === false && now - helperCheckedAt < HELPER_RECHECK_MS) return false
  helperCheckedAt = now
  if (process.platform === 'win32') {
    helperCached = false
    return false
  }
  try {
    const stat = fs.statSync(helper)
    if (!stat.isFile()) throw new Error('not a file')
    // 属主必须是 root，且不允许同组/其他人写（0o022）。
    if (stat.uid !== 0 || (stat.mode & 0o022) !== 0) throw new Error('unsafe owner/mode')
    fs.accessSync(helper, fs.constants.X_OK)
    // 免密放行确认。`-n` 保证：没有放行时会直接失败，绝不弹密码。
    // 用绝对路径：宿主进程的 PATH 由启动环境决定，不该让「找不找得到 sudo」
    // 影响权限判定；同时避免 PATH 被注入时执行到别的 sudo。
    execFileSync(SUDO_PATH, ['-n', '-l', helper], { stdio: 'ignore', timeout: 5_000 })
    helperCached = true
  } catch {
    helperCached = false
  }
  return helperCached
}

/** 便于自测：重置缓存。 */
export function resetAdminCache() {
  cached = null
  cachedFor = null
  helperCached = null
  helperCheckedAt = 0
}
