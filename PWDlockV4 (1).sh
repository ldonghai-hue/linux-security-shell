#!/bin/bash
###############################################################################
# 脚本名称: linux_security_hardening_final.sh
# 版本: v4.1 (Ubuntu 源全自动版)
# 功能描述: Linux 系统全栈安全加固 (密码策略 + 锁定策略 + 源管理 + 代理清理)
# 支持系统:
#   - RedHat 系：CentOS 7/8/9, Oracle Linux 7/8/9, RHEL 7/8/9, Rocky, Alma
#   - Debian 系：Ubuntu 22.04/24.04
#
# 【本次核心更新】
# 1. [新增] Ubuntu 软件源配置改为全自动模式 (自动备份 + 自动写入 + 自动更新)
# 2. [保留] 修复 stat 命令兼容性 & PAM 强验证机制
###############################################################################
set -e

# ================= 1. 全局配置参数 =================
# --- 密码策略 ---
PASS_MAX_DAYS=90
PASS_MIN_DAYS=0
PASS_WARN_DAYS=15
PASS_MIN_LEN=12
PASS_DIFF_OK=3
PASS_U_CREDIT=-1
PASS_L_CREDIT=-1
PASS_D_CREDIT=-1
PASS_O_CREDIT=-1
# --- 锁定策略 ---
AUTH_DENY_ATTEMPTS=5
AUTH_UNLOCK_TIME=600      # 普通用户锁定时间 (秒)
AUTH_EVEN_DENY_ROOT=1     # 是否锁定 root (1=是)
ROOT_UNLOCK_TIME=900      # Root 单独解锁时间 (秒)，防止永久锁定
# --- 功能开关 ---
ENABLE_REPO_CONFIG=true   # 【已修改】默认开启，实现全自动化加固
ENABLE_PROXY_CLEANUP=true # 是否清理代理配置
# --- 内部源与代理配置 ---
NEXUS_URL="https://dg2-ubuntu.luxshare.com.cn/repository"
SPECIFIC_PROXY="10.12.146.150:8888"
# --- 路径配置 ---
BACKUP_DIR="/tmp/hardening_backup_$(date +%Y%m%d_%H%M%S)"
ORIG_BACKUP_SUFFIX=".orig_hardening"
LOG_FILE="/tmp/linux_hardening_$(date +%Y%m%d_%H%M%S).log"

# ================= 2. 日志与辅助函数 =================
log() {
    local msg="[$(date '+%Y-%m-%d %H:%M:%S')] $1"
    echo "$msg" | tee -a "$LOG_FILE"
}

error_exit() {
    log "❌ 致命错误：$1"
    exit 1
}

# 安全备份函数
safe_backup() {
    local file=$1
    if [ ! -d "$BACKUP_DIR" ]; then
        mkdir -p "$BACKUP_DIR" || error_exit "无法创建备份目录 $BACKUP_DIR"
    fi
    if [ -f "$file" ] && [ -r "$file" ] && [ -w "$file" ]; then
        if [ ! -f "${file}${ORIG_BACKUP_SUFFIX}" ]; then
            cp -a "$file" "${file}${ORIG_BACKUP_SUFFIX}"
            log "ߛ᯸已创建永久原始备份：${file}${ORIG_BACKUP_SUFFIX}"
        fi
        cp -a "$file" "$BACKUP_DIR/$(basename "$file").run_bak"
    else
        log "⏭️  跳过备份：$file 不存在或不可读写"
    fi
}

# ================= 3. 系统识别 =================
detect_os() {
    OS_FAMILY=""
    OS_VERSION_MAJOR=""
    PAM_MODULE=""
    PWQUALITY_CONF="/etc/security/pwquality.conf"
    
    if [ -f /etc/oracle-release ]; then
        CONTENT=$(cat /etc/oracle-release)
        log "检测到 Oracle Linux: $CONTENT"
        OS_FAMILY="oraclelinux"
        OS_VERSION_MAJOR=$(echo "$CONTENT" | grep -oE "release [0-9]+" | awk '{print $2}')
    elif [ -f /etc/redhat-release ]; then
        CONTENT=$(cat /etc/redhat-release)
        log "检测到 RedHat 系发行版：$CONTENT"
        if echo "$CONTENT" | grep -qi "CentOS"; then OS_FAMILY="centos"
        elif echo "$CONTENT" | grep -qi "Red Hat Enterprise Linux"; then OS_FAMILY="rhel"
        elif echo "$CONTENT" | grep -qi "Rocky"; then OS_FAMILY="rocky"
        elif echo "$CONTENT" | grep -qi "Alma"; then OS_FAMILY="alma"
        else OS_FAMILY="rhel"; fi
        OS_VERSION_MAJOR=$(echo "$CONTENT" | grep -oE "release [0-9]+" | awk '{print $2}')
    elif [ -f /etc/os-release ] && grep -qi "Ubuntu" /etc/os-release; then
        OS_FAMILY="ubuntu"
        VERSION_ID=$(grep "^VERSION_ID=" /etc/os-release | cut -d'"' -f2)
        OS_VERSION_MAJOR=$(echo "$VERSION_ID" | cut -d'.' -f1)
        log "✅ 检测到 Ubuntu $VERSION_ID"
    else
        error_exit "无法识别操作系统类型"
    fi

    if [ -z "$OS_VERSION_MAJOR" ]; then error_exit "无法解析版本号"; fi

    if [[ "$OS_FAMILY" == "ubuntu" ]]; then
        PAM_MODULE="pam_pwquality.so"
    elif [ "$OS_VERSION_MAJOR" -eq 7 ]; then
        PAM_MODULE="pam_cracklib.so"
        [ -f "$PWQUALITY_CONF" ] && PAM_MODULE="pam_pwquality.so"
    else
        PAM_MODULE="pam_pwquality.so"
    fi
    log "✅ 系统识别：$OS_FAMILY $OS_VERSION_MAJOR (PAM: $PAM_MODULE)"
    export OS_FAMILY OS_VERSION_MAJOR PAM_MODULE
}

# ================= 4. 代理清理 =================
check_and_remove_proxy() {
    [ "$ENABLE_PROXY_CLEANUP" = false ] && { log "️  跳过代理清理"; return 0; }
    log "0. 检测系统代理配置..."
    local PROXY_FOUND=0
    local PROXY_BACKUP_DIR="$BACKUP_DIR/proxy_configs"
    mkdir -p "$PROXY_BACKUP_DIR"
    
    local ENV_FILES=("/etc/environment" "/etc/profile" "/etc/bash.bashrc" "/root/.bashrc" "/root/.bash_profile")
    for env_file in "${ENV_FILES[@]}"; do
        if [ -f "$env_file" ]; then
            if grep -q "$SPECIFIC_PROXY" "$env_file" 2>/dev/null; then
                log "⚠️  发现特定代理 $SPECIFIC_PROXY 在：$env_file"
                safe_backup "$env_file"
                sed -i "/${SPECIFIC_PROXY//./\\.}/d" "$env_file"
                sed -i "/_proxy.*${SPECIFIC_PROXY//./\\.}/d" "$env_file"
                PROXY_FOUND=1
            fi
            if grep -qiE "^(export\s+)?(http|https|ftp|no)_proxy=" "$env_file" 2>/dev/null; then
                if ! grep -q "^#.*_proxy=" "$env_file"; then
                    log "⚠️  发现通用代理配置在：$env_file"
                    safe_backup "$env_file"
                    sed -i 's/^\(export\s\+\)\?\(http_proxy\|https_proxy\|ftp_proxy\|HTTP_PROXY\|HTTPS_PROXY\|FTP_PROXY\|no_proxy\|NO_PROXY\)=/# &/' "$env_file"
                    PROXY_FOUND=1
                fi
            fi
        fi
    done

    if [[ "$OS_FAMILY" == "ubuntu" ]]; then
        local APT_CONF="/etc/apt/apt.conf"
        local APT_CONF_D="/etc/apt/apt.conf.d"
        if [ -f "$APT_CONF" ]; then
            if grep -qiE "Acquire::http::Proxy" "$APT_CONF"; then
                log "⚠️  发现APT代理配置在：$APT_CONF"
                safe_backup "$APT_CONF"
                sed -i '/Acquire::http::Proxy/d' "$APT_CONF"
                sed -i '/Acquire::https::Proxy/d' "$APT_CONF"
                PROXY_FOUND=1
            fi
        fi
        for apt_conf in $(ls $APT_CONF_D/*.conf 2>/dev/null); do
            if grep -qiE "Acquire::http::Proxy" "$apt_conf"; then
                log "️  发现APT代理配置在：$apt_conf"
                safe_backup "$apt_conf"
                sed -i '/Acquire::http::Proxy/d' "$apt_conf"
                sed -i '/Acquire::https::Proxy/d' "$apt_conf"
                PROXY_FOUND=1
            fi
        done
    else
        local YUM_CONF="/etc/yum.conf"
        local DNF_CONF="/etc/dnf/dnf.conf"
        if [ -f "$YUM_CONF" ]; then
            if grep -q "proxy=" "$YUM_CONF"; then
                log "⚠️  发现YUM代理配置在：$YUM_CONF"
                safe_backup "$YUM_CONF"
                sed -i '/^proxy=/d' "$YUM_CONF"
                PROXY_FOUND=1
            fi
        fi
        if [ -f "$DNF_CONF" ]; then
            if grep -q "proxy=" "$DNF_CONF"; then
                log "⚠️  发现DNF代理配置在：$DNF_CONF"
                safe_backup "$DNF_CONF"
                sed -i '/^proxy=/d' "$DNF_CONF"
                PROXY_FOUND=1
            fi
        fi
    fi
    
    unset http_proxy https_proxy HTTP_PROXY HTTPS_PROXY ftp_proxy no_proxy
    export http_proxy="" https_proxy="" HTTP_PROXY="" HTTPS_PROXY=""
    [ $PROXY_FOUND -eq 0 ] && log "✅ 未检测到需要清理的代理配置"
}

# ================= 5. 软件源配置 (全版本精准适配 + EPEL 支持) =================
configure_repos() {
    [ "$ENABLE_REPO_CONFIG" = false ] && { log "️  跳过软件源配置 (默认关闭)"; return 0; }
    log "2. 开始配置内部软件源..."
    
    # ================= RedHat / Oracle / CentOS / Rocky 系处理 =================
    if [[ "$OS_FAMILY" =~ (centos|oraclelinux|rhel|rocky|alma) ]]; then
        local REPO_DIR="/etc/yum.repos.d"
        mkdir -p "$BACKUP_DIR/yum.repos.d.bak"
        
        # 备份现有 repo 文件
        for file in $(ls $REPO_DIR/*.repo 2>/dev/null); do
            cp "$file" "$BACKUP_DIR/yum.repos.d.bak/"
        done
        
        local NEW_BASE_FILE="$REPO_DIR/nexus_internal_base.repo"
        local NEW_EPEL_FILE="$REPO_DIR/nexus_internal_epel.repo"
        
        # 如果文件已存在，提示并跳过
        if [ -f "$NEW_BASE_FILE" ]; then
            log "ℹ️  基础源文件 $NEW_BASE_FILE 已存在，跳过创建。"
        else
            # 动态确定 Base URL
            local BASE_URL=""
            local BASE_NAME=""
            local GPG_KEY_LINE=""
            
            if [[ "$OS_FAMILY" == "oraclelinux" ]]; then
                if [ "$OS_VERSION_MAJOR" == "9" ]; then
                    BASE_URL="${NEXUS_URL}/ol9-group/"
                    BASE_NAME="Nexus Proxy Oracle Linux 9 Group Repository"
                elif [ "$OS_VERSION_MAJOR" == "8" ]; then
                    BASE_URL="${NEXUS_URL}/ol8-group/"
                    BASE_NAME="Nexus Proxy Oracle Linux 8 Group Repository"
                elif [ "$OS_VERSION_MAJOR" == "7" ]; then
                    BASE_URL="${NEXUS_URL}/ol7-group/"
                    BASE_NAME="Oracle Linux 7 - Nexus Group Repo"
                    GPG_KEY_LINE="gpgkey=file:///etc/pki/rpm-gpg/RPM-GPG-KEY-oracle-ol7"
                fi
            elif [[ "$OS_FAMILY" == "centos" ]]; then
                if [ "$OS_VERSION_MAJOR" == "7" ]; then
                    BASE_URL="${NEXUS_URL}/my-centos7-group/"
                    BASE_NAME="Nexus CentOS 7 Repository"
                elif [ "$OS_VERSION_MAJOR" == "8" ]; then
                    BASE_URL="${NEXUS_URL}/my-centos8-group/"
                    BASE_NAME="Nexus CentOS 8 Repository"
                fi
            elif [[ "$OS_FAMILY" == "rocky" ]]; then
                if [ "$OS_VERSION_MAJOR" == "8" ]; then
                    BASE_URL="${NEXUS_URL}/my-rocky8-group/"
                    BASE_NAME="Nexus Rocky Linux 8 Group"
                fi
            else
                # 通用兜底 (RHEL, Alma, 或其他未知版本)
                BASE_URL="${NEXUS_URL}/base/$OS_FAMILY/$OS_VERSION_MAJOR/"
                BASE_NAME="Internal Nexus Repository - $OS_FAMILY $OS_VERSION_MAJOR"
                log "️  未匹配到特例路径，使用通用路径: $BASE_URL"
            fi
            
            if [ -n "$BASE_URL" ]; then
                cat > "$NEW_BASE_FILE" <<EOF
# Auto-generated by linux_security_hardening.sh
[nexus_internal]
name=$BASE_NAME
baseurl=$BASE_URL
enabled=1
gpgcheck=0
$GPG_KEY_LINE
priority=1
EOF
                sed -i '/^$/d' "$NEW_BASE_FILE"
                log "✅ 已添加基础源配置: $BASE_URL"
            fi
        fi
        
        # ================= 处理 EPEL 源 (仅针对 CentOS 7/8 和 Rocky 8) =================
        local EPEL_URL=""
        local EPEL_NAME=""
        
        if [[ "$OS_FAMILY" == "centos" && "$OS_VERSION_MAJOR" == "7" ]]; then
            EPEL_URL="${NEXUS_URL}/my-epel7-group/"
            EPEL_NAME="Nexus EPEL for CentOS 7"
        elif [[ "$OS_FAMILY" == "centos" && "$OS_VERSION_MAJOR" == "8" ]]; then
            EPEL_URL="${NEXUS_URL}/epel-centos8-group/"
            EPEL_NAME="Nexus EPEL for CentOS 8"
        elif [[ "$OS_FAMILY" == "rocky" && "$OS_VERSION_MAJOR" == "8" ]]; then
            EPEL_URL="${NEXUS_URL}/epel-centos8-group/"
            EPEL_NAME="Nexus EPEL for Rocky Linux 8"
        fi
        
        if [ -n "$EPEL_URL" ]; then
            if [ -f "$NEW_EPEL_FILE" ]; then
                log "ℹ️  EPEL 源文件 $NEW_EPEL_FILE 已存在，跳过创建。"
            else
                cat > "$NEW_EPEL_FILE" <<EOF
# Auto-generated by linux_security_hardening.sh
[nexus_epel]
name=$EPEL_NAME
baseurl=$EPEL_URL
enabled=1
gpgcheck=0
priority=1
EOF
                log "✅ 已添加 EPEL 源配置: $EPEL_URL"
            fi
        fi
        
        # 刷新缓存
        if command -v dnf &> /dev/null; then 
            dnf makecache -y 
        else 
            yum makecache -y 
        fi
        
    # ================= Ubuntu 系处理 =================
    elif [[ "$OS_FAMILY" == "ubuntu" ]]; then
        log "检测到 Ubuntu，正在自动配置内部源..."
        
        # 1. 获取版本信息
        if ! command -v lsb_release &> /dev/null; then
            error_exit "Ubuntu 系统缺少 lsb_release 命令"
        fi
        UBUNTU_CODENAME=$(lsb_release -cs) # noble, jammy
        VERSION_ID=$(grep "^VERSION_ID=" /etc/os-release | cut -d'"' -f2) # 24.04, 22.04
        
        # 2. 动态构造路径后缀
        VER_NO_DOT=${VERSION_ID//./}
        SUB_PATH="apt-proxy-ubuntu-${VER_NO_DOT}"
        NEXUS_APT_URL="${NEXUS_URL}/${SUB_PATH}/"
        
        log "ℹ️  目标源地址: $NEXUS_APT_URL"
        log "ℹ️  版本代号: $UBUNTU_CODENAME"
        
        local SOURCES_LIST="/etc/apt/sources.list"
        local BACKUP_SOURCES="${SOURCES_LIST}.bak.auto_$(date +%s)"
        
        # 3. 备份原有配置
        if [ -f "$SOURCES_LIST" ]; then
            cp -a "$SOURCES_LIST" "$BACKUP_SOURCES"
            log "️  已备份原 sources.list 到 $BACKUP_SOURCES"
            safe_backup "$SOURCES_LIST"
        else
            log "⚠️  $SOURCES_LIST 不存在，将直接创建"
        fi
        
        # 4. 智能生成组件列表
        COMPONENTS="main restricted universe multiverse"
        EXTRA_LINES=""
        
        if [ "$UBUNTU_CODENAME" == "noble" ]; then
            EXTRA_LINES="deb $NEXUS_APT_URL ${UBUNTU_CODENAME}-backports $COMPONENTS"
        fi
        
        CONTENT="deb $NEXUS_APT_URL ${UBUNTU_CODENAME} $COMPONENTS
deb $NEXUS_APT_URL ${UBUNTU_CODENAME}-updates $COMPONENTS
deb $NEXUS_APT_URL ${UBUNTU_CODENAME}-security $COMPONENTS"

        if [ -n "$EXTRA_LINES" ]; then
            CONTENT="$CONTENT
$EXTRA_LINES"
        fi
        
        echo "$CONTENT" > "$SOURCES_LIST"
        log "✅ 已写入适配 $UBUNTU_CODENAME 的内部源配置"
        
        log " 正在更新 APT 缓存..."
        if apt-get update -qq; then
            log "✅ APT 缓存更新成功"
        else
            error_exit "❌ APT 缓存更新失败！请检查网络。原配置已备份在 $BACKUP_SOURCES"
        fi
    fi
}

# ================= 6. 安装依赖 =================
install_dependencies() {
    log "3. 检查并安装必要依赖..."
    if [ "$PAM_MODULE" == "pam_pwquality.so" ]; then
        if [ "$OS_FAMILY" == "ubuntu" ]; then
            if ! dpkg -l | grep -q libpam-pwquality; then
                log "⚠️  安装 libpam-pwquality..."
                # 此时源应该已经配置好了，直接安装
                apt-get install -y libpam-pwquality
            fi
        else
            if ! rpm -qa | grep -q libpwquality; then
                log "️  安装 libpwquality..."
                if command -v dnf &> /dev/null; then dnf install -y libpwquality; else yum install -y libpwquality; fi
            fi
        fi
    fi
    log "✅ 依赖检查完成"
}

# ================= 7. 配置 login.defs =================
configure_login_defs() {
    log "4. 配置 /etc/login.defs..."
    local file="/etc/login.defs"
    [ ! -f "$file" ] && { log "⚠️  $file 不存在"; return 0; }
    safe_backup "$file"
    local -A params=( ["PASS_MAX_DAYS"]=$PASS_MAX_DAYS ["PASS_MIN_DAYS"]=$PASS_MIN_DAYS ["PASS_WARN_AGE"]=$PASS_WARN_DAYS )
    for key in PASS_MAX_DAYS PASS_MIN_DAYS PASS_WARN_AGE; do
        val=${params[$key]}
        if grep -q "^$key" "$file"; then
            sed -i "s/^$key.*/$key   $val/" "$file"
        else
            echo "$key   $val" >> "$file"
        fi
    done
}

# ================= 8. 应用用户策略 =================
apply_user_policy() {
    log "5. 应用策略到现有用户..."
    chage -M "$PASS_MAX_DAYS" -m "$PASS_MIN_DAYS" -W "$PASS_WARN_DAYS" root 2>/dev/null || true
    local USER_LIST=$(awk -F: '$3>=1000 && $3!=65534 && $3!=99 {print $1}' /etc/passwd)
    if [ -z "$USER_LIST" ]; then
        log "ℹ️  未检测到需要应用策略的普通用户"
        return 0
    fi
    for user in $USER_LIST; do
        chage -M "$PASS_MAX_DAYS" -m "$PASS_MIN_DAYS" -W "$PASS_WARN_DAYS" "$user" 2>/dev/null || {
            log "⚠️  应用策略到用户 $user 失败，跳过"
        }
    done
}

# ================= 9. 配置密码复杂度 (PAM) =================
configure_complexity() {
    log "6. 配置密码复杂度 ($PAM_MODULE)..."
    if [ -f "$PWQUALITY_CONF" ]; then
        safe_backup "$PWQUALITY_CONF"
        local -A pwq_params=( ["minlen"]=$PASS_MIN_LEN ["dcredit"]=$PASS_D_CREDIT ["ucredit"]=$PASS_U_CREDIT ["lcredit"]=$PASS_L_CREDIT ["ocredit"]=$PASS_O_CREDIT ["difok"]=$PASS_DIFF_OK ["enforce_for_root"]=1 ["retry"]=3 ["maxrepeat"]=3 )
        for key in "${!pwq_params[@]}"; do
            val=${pwq_params[$key]}
            if grep -q "^$key" "$PWQUALITY_CONF"; then
                sed -i "s/^$key.*/$key = $val/" "$PWQUALITY_CONF"
            else
                echo "$key = $val" >> "$PWQUALITY_CONF"
            fi
        done
    fi
    
    local PAM_LINE=""
    if [ "$PAM_MODULE" == "pam_pwquality.so" ]; then
        PAM_LINE="password requisite pam_pwquality.so try_first_pass local_users_only enforce_for_root retry=3"
    else
        PAM_LINE="password requisite pam_cracklib.so retry=3 difok=$PASS_DIFF_OK minlen=$PASS_MIN_LEN"
    fi
    
    local PAM_FILES=()
    if [ "$OS_FAMILY" == "ubuntu" ]; then PAM_FILES=("/etc/pam.d/common-password")
    else PAM_FILES=("/etc/pam.d/system-auth" "/etc/pam.d/password-auth"); fi
    
    for PAM_FILE in "${PAM_FILES[@]}"; do
        [ ! -f "$PAM_FILE" ] && continue
        safe_backup "$PAM_FILE"
        sed -i '/pam_cracklib.so/d' "$PAM_FILE"
        sed -i '/pam_pwquality.so/d' "$PAM_FILE"
        if grep -q "pam_unix.so" "$PAM_FILE"; then
            sed -i "/pam_unix.so/i $PAM_LINE" "$PAM_FILE"
        else
            echo "$PAM_LINE" >> "$PAM_FILE"
        fi
        # ===================== 修复2：新增PAM写入强验证 =====================
        if ! grep -q "pam_pwquality.so\|pam_cracklib.so" "$PAM_FILE"; then
            error_exit "❌ 严重错误：密码复杂度模块写入 $PAM_FILE 失败！"
        fi
        # ====================================================================
        log "✅ 已更新 $PAM_FILE"
    done
}

# ================= 10. 配置登录锁定策略 =================
configure_lockout() {
    log "7. 配置登录失败锁定策略..."
    mkdir -p /var/run/faillock
    chmod 0700 /var/run/faillock
    chown root:root /var/run/faillock
    
    if [[ "$OS_FAMILY" =~ (centos|rhel|oraclelinux|rocky|alma) ]]; then
        if [ "$OS_VERSION_MAJOR" -ge 8 ]; then
            log "检测到 RHEL 8+/CentOS 8+，使用 authselect 管理 PAM..."
            if command -v authselect &> /dev/null; then
                if ! authselect current | grep -q "with-faillock"; then
                    log "正在启用 authselect with-faillock 特性..."
                    authselect enable-feature with-faillock --force 2>/dev/null || {
                        log "️ enable-feature 失败，尝试重新选择 profile..."
                        local current_profile=$(authselect current -n 2>/dev/null || echo "sssd")
                        authselect select "$current_profile" with-faillock --force || error_exit "authselect 配置失败"
                    }
                else
                    log "✅ authselect 已包含 with-faillock 特性"
                fi
            else
                error_exit "RHEL 8+ 系统未找到 authselect 命令"
            fi
            safe_backup "/etc/security/faillock.conf"
            cat > /etc/security/faillock.conf <<EOF
dir = /var/run/faillock
deny = $AUTH_DENY_ATTEMPTS
unlock_time = $AUTH_UNLOCK_TIME
silent
audit
$( [ "$AUTH_EVEN_DENY_ROOT" -eq 1 ] && echo "even_deny_root" )
$( [ "$AUTH_EVEN_DENY_ROOT" -eq 1 ] && echo "root_unlock_time = $ROOT_UNLOCK_TIME" )
EOF
            # ===================== 修复2：新增faillock配置验证 =====================
            if ! grep -q "deny = $AUTH_DENY_ATTEMPTS" /etc/security/faillock.conf; then
                error_exit "❌ 严重错误：faillock 配置文件写入失败！"
            fi
            # ======================================================================
            log "✅ 已配置 faillock.conf (RHEL 8+)"
        else
            log "检测到 CentOS 7，使用 pam_tally2..."
            local PAM_FILES=("/etc/pam.d/system-auth" "/etc/pam.d/password-auth")
            for p in "${PAM_FILES[@]}"; do
                [ ! -f "$p" ] && continue
                safe_backup "$p"
                sed -i '/pam_tally2.so/d' "$p"
                local TALLY2_AUTH="auth        required      pam_tally2.so deny=$AUTH_DENY_ATTEMPTS unlock_time=$AUTH_UNLOCK_TIME onerr=fail no_magic_root even_deny_root root_unlock_time=$ROOT_UNLOCK_TIME"
                local TALLY2_ACC="account     required      pam_tally2.so"
                sed -i "/^auth.*pam_unix.so/i $TALLY2_AUTH" "$p"
                sed -i "/^account.*pam_unix.so/i $TALLY2_ACC" "$p"
                # ===================== 修复2：新增pam_tally2写入验证 =====================
                if ! grep -q "pam_tally2.so" "$p"; then
                    error_exit "❌ 严重错误：pam_tally2 写入 $p 失败！"
                fi
                # ========================================================================
            done
            log "✅ 已配置 pam_tally2 (CentOS 7)"
        fi
    elif [[ "$OS_FAMILY" == "ubuntu" ]]; then
        log "检测到 Ubuntu，配置 pam_faillock..."
        local FA="/etc/pam.d/common-auth"
        local FAC="/etc/pam.d/common-account"
        [ -f "$FA" ] && safe_backup "$FA"
        [ -f "$FAC" ] && safe_backup "$FAC"
        if [ -f "$FA" ]; then
            sed -i '/pam_faillock.so/d' "$FA"
            local PREAUTH_LINE="auth    required    pam_faillock.so preauth silent audit deny=$AUTH_DENY_ATTEMPTS unlock_time=$AUTH_UNLOCK_TIME even_deny_root root_unlock_time=$ROOT_UNLOCK_TIME"
            sed -i "/^auth/Ii $PREAUTH_LINE" "$FA"
            sed -i "/^auth.*pam_unix.so/a auth    [default=die] pam_faillock.so authfail audit deny=$AUTH_DENY_ATTEMPTS unlock_time=$AUTH_UNLOCK_TIME even_deny_root root_unlock_time=$ROOT_UNLOCK_TIME" "$FA"
            sed -i "/pam_faillock.so authfail/a auth    sufficient    pam_faillock.so authsucc audit deny=$AUTH_DENY_ATTEMPTS unlock_time=$AUTH_UNLOCK_TIME even_deny_root root_unlock_time=$ROOT_UNLOCK_TIME" "$FA"
            # ===================== 修复2：新增Ubuntu pam_faillock验证 =====================
            if ! grep -q "pam_faillock.so" "$FA"; then
                error_exit "❌ 严重错误：pam_faillock 写入 $FA 失败！"
            fi
            # ============================================================================
            log "✅ 已更新 common-auth"
        fi
        if [ -f "$FAC" ]; then
            sed -i '/pam_faillock.so/d' "$FAC"
            echo "account required    pam_faillock.so" >> "$FAC"
            # ===================== 修复2：新增common-account验证 =====================
            if ! grep -q "pam_faillock.so" "$FAC"; then
                error_exit "❌ 严重错误：pam_faillock 写入 $FAC 失败！"
            fi
            # ========================================================================
            log "✅ 已更新 common-account"
        fi
    fi
}

# ================= 11. 限制 su 权限 =================
restrict_su_to_wheel() {
    log "8. 安全加固：限制仅 wheel 组用户可 su 切换 root..."
    local SU_PAM="/etc/pam.d/su"
    [ -f "$SU_PAM" ] && safe_backup "$SU_PAM"
    if [ -f "$SU_PAM" ]; then
        sed -i 's/^auth[[:space:]]*required[[:space:]]*pam_wheel.so/#&/' "$SU_PAM"
        local WHEEL_LINE="auth       required    pam_wheel.so group=wheel"
        if ! grep -qxF "$WHEEL_LINE" "$SU_PAM"; then
            echo "$WHEEL_LINE" >> "$SU_PAM"
            log "✅ su 权限已限制为仅 wheel 组可用"
        fi
    fi
    if ! grep -q "^wheel:" /etc/group; then
        groupadd wheel
        log "✅ wheel 组已创建"
    fi
}

# ================= 12. 验证 (已修复stat命令) =================
validate() {
    log "9. 验证配置..."
    local ERR=0
    if [ "$PAM_MODULE" == "pam_pwquality.so" ]; then
        if [ ! -f /lib/x86_64-linux-gnu/security/pam_pwquality.so ] && [ ! -f /lib64/security/pam_pwquality.so ]; then
            log "❌ 警告：找不到 pam_pwquality.so 模块文件!"
            ERR=1
        fi
    fi
    if [ -d /var/run/faillock ]; then
        local PERM
        # ===================== 修复1：stat命令兼容修复 (GNU优先+BSD兜底) =====================
        if PERM=$(stat -c "%a" "/var/run/faillock" 2>/dev/null); then
            : # GNU stat 执行成功
        else
            PERM=$(stat -f "%Mp%Lp" "/var/run/faillock" 2>/dev/null | tail -c 4 | head -c 3)
        fi
        # ==================================================================================
        if [ "$PERM" != "700" ]; then
            log "⚠️  警告：faillock 目录权限应为 700，当前为 $PERM"
            ERR=1
        fi
    fi
    [ $ERR -eq 0 ] && log "✅ 所有配置验证通过"
    return $ERR
}

# ================= 主流程 =================
main() {
    echo "=========================================="
    echo "  Linux 安全加固脚本 (v4.1 全自动源版)"
    echo "=========================================="
    if [ "$EUID" -ne 0 ]; then echo "❌ 请使用 root 运行"; exit 1; fi
    mkdir -p "$BACKUP_DIR" || error_exit "无法创建备份目录"
    log "备份目录：$BACKUP_DIR"
    log "日志文件：$LOG_FILE"
    
    detect_os
    check_and_remove_proxy
    configure_repos       # 现在会自动配置 Ubuntu 源
    install_dependencies  # 依赖安装将使用新配置的源
    configure_login_defs
    apply_user_policy
    configure_complexity
    configure_lockout
    restrict_su_to_wheel
    validate
    
    echo ""
    echo "=========================================="
    echo "  ✅ 加固执行完成"
    echo "=========================================="
    echo "系统：$OS_FAMILY $OS_VERSION_MAJOR"
    echo "密码有效期：$PASS_MAX_DAYS 天"
    echo "锁定策略：$AUTH_DENY_ATTEMPTS 次失败锁定 $AUTH_UNLOCK_TIME 秒"
    echo "Root 保护：已启用，解锁时间 $ROOT_UNLOCK_TIME 秒"
    echo "su 权限：仅 wheel 组可切换 root"
    echo "软件源：已自动配置为内部 Nexus 源"
    echo ""
    echo "️  后续操作建议:"
    echo "1. 测试密码策略：passwd 用户名"
    echo "2. 授权用户 su 权限：usermod -aG wheel 用户名"
    echo "3. 回滚方式：从 $BACKUP_DIR 恢复配置文件"
    echo "=========================================="
}

main