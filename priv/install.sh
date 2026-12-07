#!/bin/sh
# 安装 dsh-cf-pin 的提权写入口。
#
# 用法（需要你自己执行，安装器会要求 sudo）：
#     sudo sh priv/install.sh
#     sudo sh priv/install.sh --uninstall
#
# 它做三件事，每一步都可逆：
#   1. 把 priv/cf-pin-apply 装到 /usr/local/libexec/，属主 root:wheel、权限 0755。
#      —— 属主必须是 root 且不可被普通用户改写，否则「sudo 放行」等于直接送 root。
#   2. 写 /etc/sudoers.d/cf-pin，只放行这一个脚本、且**不允许任何参数**。
#   3. 用 visudo 校验 sudoers 语法；校验失败就立刻回滚，绝不留下坏掉的 sudoers。
set -eu

HELPER_SRC=$(dirname "$0")/cf-pin-apply
HELPER_DST=/usr/local/libexec/cf-pin-apply
SUDOERS=/etc/sudoers.d/cf-pin

if [ "$(id -u)" -ne 0 ]; then
  echo "[X] 需要 root，请用：sudo sh priv/install.sh" >&2
  exit 1
fi

if [ "${1:-}" = "--uninstall" ]; then
  rm -f "$SUDOERS" "$HELPER_DST"
  echo "[√] 已移除 $SUDOERS 与 $HELPER_DST"
  echo "    插件会退回「只测量、不写入」的状态（need-admin）。"
  exit 0
fi

TARGET_USER=${SUDO_USER:-}
if [ -z "$TARGET_USER" ] || [ "$TARGET_USER" = "root" ]; then
  echo "[X] 无法确定要授权的用户（SUDO_USER 为空）。请用 sudo 运行，而不是以 root 登录后直接跑。" >&2
  exit 1
fi

# ---- 1. 装助手
mkdir -p "$(dirname "$HELPER_DST")"
# root 组在 macOS 上叫 wheel、在 Linux 上叫 root；按平台取，猜错会让 install 失败。
if [ "$(uname -s)" = "Darwin" ]; then ROOT_GROUP=wheel; else ROOT_GROUP=root; fi
install -o root -g "$ROOT_GROUP" -m 0755 "$HELPER_SRC" "$HELPER_DST"

# 装完再确认一遍：属主必须 root，且同组/其他人不可写。
# stat 的参数在 BSD(macOS) 与 GNU(Linux) 上完全不同，必须分开取。
if [ "$(uname -s)" = "Darwin" ]; then
  OWNER=$(stat -f '%Su' "$HELPER_DST")
  MODE=$(stat -f '%Mp%Lp' "$HELPER_DST")
else
  OWNER=$(stat -c '%U' "$HELPER_DST")
  MODE=$(stat -c '%a' "$HELPER_DST")
fi
if [ "$OWNER" != "root" ]; then
  echo "[X] 助手属主异常（${OWNER}），已中止" >&2
  exit 1
fi
# 组写位与其他人写位任一被置上，就说明这个助手可被非 root 改写 → 以 root 运行它是送 root。
# 用算术而不是字符串匹配：`775` 只差末位，模式匹配会漏掉。
if [ $(( 0$MODE & 0020 )) -ne 0 ] || [ $(( 0$MODE & 0002 )) -ne 0 ]; then
  echo "[X] 助手权限过宽（${MODE}）：同组或其他人可写，已中止" >&2
  exit 1
fi
echo "[√] 已安装 ${HELPER_DST}（root:${ROOT_GROUP} ${MODE}）"

# ---- 2. 写 sudoers：只放行这一个命令，参数列表为空
#
# `""` 是 sudoers 里「不允许任何参数」的写法。没有它，`sudo cf-pin-apply x y`
# 也会被放行；有了它，调用方一个参数都塞不进去。
TMP_SUDOERS=$(mktemp)
trap 'rm -f "$TMP_SUDOERS"' EXIT
cat > "$TMP_SUDOERS" <<EOF
# 由 dsh-cf-pin 的 priv/install.sh 生成；卸载：sudo sh priv/install.sh --uninstall
# 只放行这一个脚本，且不允许任何参数。
$TARGET_USER ALL=(root) NOPASSWD: $HELPER_DST ""
EOF

# ---- 3. 先校验语法，再落地；坏了就回滚
if ! visudo -c -f "$TMP_SUDOERS" >/dev/null 2>&1; then
  echo "[X] sudoers 语法校验失败，未做任何改动" >&2
  visudo -c -f "$TMP_SUDOERS" >&2 || true
  exit 1
fi

install -o root -g wheel -m 0440 "$TMP_SUDOERS" "$SUDOERS"
if ! visudo -c >/dev/null 2>&1; then
  echo "[X] 落地后 sudoers 校验失败，正在回滚" >&2
  rm -f "$SUDOERS"
  exit 1
fi
echo "[√] 已写入 ${SUDOERS}（${TARGET_USER}，仅 ${HELPER_DST}，无参数）"

echo
echo "下一步：无需重启 DSH —— 插件每 30 秒重探一次助手可用性，"
echo "       插件的「权限」一行会在半分钟内变成「普通用户，经提权助手写入」。"
echo "卸载：sudo sh priv/install.sh --uninstall"
