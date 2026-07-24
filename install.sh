#!/usr/bin/env bash
set -Eeuo pipefail

REPOSITORY="pthoelken/blacklist-zabbix-monitoring"
BRANCH="${BLACKLIST_INSTALL_BRANCH:-main}"
RAW_BASE="${BLACKLIST_RAW_BASE:-https://raw.githubusercontent.com/${REPOSITORY}/${BRANCH}}"
LOCAL_SOURCE_DIR="${BLACKLIST_SOURCE_DIR:-}"

INSTALL_SCRIPT_PATH="/usr/local/libexec/zabbix_blacklist_checker.py"
INSTALL_CONFIG_PATH="/etc/zabbix/blacklist-checker.json"
INSTALL_SHARE_DIR="/usr/local/share/blacklist-zabbix-monitoring"
MINIMUM_AGENT_TIMEOUT=10

TEMP_DIR=""
TARGETS_FILE=""
AGENT_BINARY=""
AGENT_CONFIG=""
AGENT_INCLUDE_DIR=""
AGENT_SERVICE=""
PYTHON_BINARY=""
DISABLE_SPAMHAUS=0

log() {
    printf '[blacklist-zabbix-monitoring] %s\n' "$*"
}

warn() {
    printf '[blacklist-zabbix-monitoring] WARNING: %s\n' "$*" >&2
}

die() {
    printf '[blacklist-zabbix-monitoring] ERROR: %s\n' "$*" >&2
    exit 1
}

cleanup() {
    if [[ -n "${TEMP_DIR}" && -d "${TEMP_DIR}" ]]; then
        rm -rf -- "${TEMP_DIR}"
    fi
}

trap cleanup EXIT

require_root() {
    if [[ "${EUID}" -ne 0 ]]; then
        die "Run this installer as root, for example: wget -qO- ${RAW_BASE}/install.sh | sudo bash"
    fi
    if [[ "$(uname -s)" != "Linux" ]]; then
        die "This installer currently supports Linux Zabbix Agent hosts only."
    fi
}

install_dependencies() {
    local packages=()

    command -v python3 >/dev/null 2>&1 || packages+=(python3)
    command -v dig >/dev/null 2>&1 || packages+=(dnsutils)

    if [[ "${#packages[@]}" -eq 0 ]]; then
        return
    fi

    log "Installing required packages: ${packages[*]}"
    if command -v apt-get >/dev/null 2>&1; then
        apt-get update
        apt-get install -y python3 dnsutils ca-certificates
    elif command -v dnf >/dev/null 2>&1; then
        dnf install -y python3 bind-utils ca-certificates
    elif command -v yum >/dev/null 2>&1; then
        yum install -y python3 bind-utils ca-certificates
    elif command -v zypper >/dev/null 2>&1; then
        zypper --non-interactive install python3 bind-utils ca-certificates
    elif command -v apk >/dev/null 2>&1; then
        apk add --no-cache python3 bind-tools ca-certificates
    else
        die "Install Python 3 and dig (dnsutils/bind-utils) manually, then run the installer again."
    fi
}

detect_agent() {
    if command -v systemctl >/dev/null 2>&1 && systemctl is-active --quiet zabbix-agent2; then
        AGENT_BINARY="$(command -v zabbix_agent2)"
        AGENT_CONFIG="/etc/zabbix/zabbix_agent2.conf"
        AGENT_INCLUDE_DIR="/etc/zabbix/zabbix_agent2.d"
        AGENT_SERVICE="zabbix-agent2"
    elif command -v systemctl >/dev/null 2>&1 && systemctl is-active --quiet zabbix-agent; then
        AGENT_BINARY="$(command -v zabbix_agentd)"
        AGENT_CONFIG="/etc/zabbix/zabbix_agentd.conf"
        AGENT_INCLUDE_DIR="/etc/zabbix/zabbix_agentd.d"
        AGENT_SERVICE="zabbix-agent"
    elif command -v zabbix_agent2 >/dev/null 2>&1; then
        AGENT_BINARY="$(command -v zabbix_agent2)"
        AGENT_CONFIG="/etc/zabbix/zabbix_agent2.conf"
        AGENT_INCLUDE_DIR="/etc/zabbix/zabbix_agent2.d"
        AGENT_SERVICE="zabbix-agent2"
    elif command -v zabbix_agentd >/dev/null 2>&1; then
        AGENT_BINARY="$(command -v zabbix_agentd)"
        AGENT_CONFIG="/etc/zabbix/zabbix_agentd.conf"
        AGENT_INCLUDE_DIR="/etc/zabbix/zabbix_agentd.d"
        AGENT_SERVICE="zabbix-agent"
    else
        die "No Zabbix Agent or Zabbix Agent 2 installation was found. Install the agent first."
    fi

    [[ -f "${AGENT_CONFIG}" ]] || die "Zabbix Agent configuration not found: ${AGENT_CONFIG}"
    getent passwd zabbix >/dev/null 2>&1 || die "The required system user 'zabbix' does not exist."
    getent group zabbix >/dev/null 2>&1 || die "The required system group 'zabbix' does not exist."
    log "Detected ${AGENT_SERVICE} (${AGENT_BINARY})."
}

download_file() {
    local relative_path="$1"
    local destination="$2"

    if [[ -n "${LOCAL_SOURCE_DIR}" ]]; then
        install -m 0644 "${LOCAL_SOURCE_DIR}/${relative_path}" "${destination}"
    elif command -v wget >/dev/null 2>&1; then
        wget --quiet --https-only --output-document="${destination}" "${RAW_BASE}/${relative_path}"
    elif command -v curl >/dev/null 2>&1; then
        curl --fail --silent --show-error --location --proto '=https' \
            --output "${destination}" "${RAW_BASE}/${relative_path}"
    else
        die "wget or curl is required to download repository files."
    fi
}

stage_repository_files() {
    TEMP_DIR="$(mktemp -d /tmp/blacklist-zabbix-monitoring.XXXXXX)"
    TARGETS_FILE="${TEMP_DIR}/targets.tsv"
    : > "${TARGETS_FILE}"

    download_file "scripts/zabbix_blacklist_checker.py" "${TEMP_DIR}/checker.py"
    download_file "config/blacklist-checker.json" "${TEMP_DIR}/default-config.json"
    download_file "config/userparameter_blacklist.conf" "${TEMP_DIR}/userparameter.conf"
    download_file "templates/zabbix_template_mail_reputation_dnsbl.yaml" "${TEMP_DIR}/template.yaml"
    chmod 0755 "${TEMP_DIR}/checker.py"
}

spamhaus_resolver_for_test() {
    [[ -f "${INSTALL_CONFIG_PATH}" ]] || return 0

    "${PYTHON_BINARY}" - "${INSTALL_CONFIG_PATH}" <<'PY'
import json
import sys

path = sys.argv[1]
with open(path, "r", encoding="utf-8") as source:
    config = json.load(source)

global_resolver = str(config.get("resolver", "")).strip()
for zone in config.get("zones", []):
    if zone.get("id") not in {"spamhaus-zen", "spamhaus-dbl"}:
        continue
    if not zone.get("enabled", True):
        continue
    if not str(zone.get("zone", "")).endswith(".spamhaus.org"):
        continue
    print(str(zone.get("resolver", "")).strip() or global_resolver)
    raise SystemExit(0)

raise SystemExit(1)
PY
}

spamhaus_test_query() {
    local resolver="${1:-}"
    local -a command=(dig)

    if [[ -n "${resolver}" ]]; then
        command+=("@${resolver}")
    fi
    command+=(+short +time=4 +tries=1 2.0.0.127.zen.spamhaus.org A)
    "${command[@]}" 2>/dev/null || true
}

detect_spamhaus_access() {
    local response=""
    local rejection_code=""
    local resolver=""
    local resolver_description="system resolver"

    if ! resolver="$(spamhaus_resolver_for_test)"; then
        log "Skipping the Spamhaus resolver test because its legacy zones are disabled or replaced by DQS/custom zones."
        return
    fi
    if [[ -n "${resolver}" ]]; then
        resolver_description="${resolver}"
    fi

    response="$(spamhaus_test_query "${resolver}")"
    if [[ "${response}" == *"127.255.255.254"* ]]; then
        rejection_code="127.255.255.254"
    elif [[ "${response}" == *"127.255.255.255"* ]]; then
        rejection_code="127.255.255.255"
    else
        return 0
    fi

    DISABLE_SPAMHAUS=1
    warn "Spamhaus rejected resolver ${resolver_description} (${rejection_code}). Spamhaus ZEN and DBL will be disabled. No DNS settings, packages, or services will be changed. Configure Spamhaus DQS or an allowed custom resolver and re-enable both providers to restore Spamhaus monitoring."
}

add_target() {
    local candidate="$1"
    local quiet="${2:-0}"
    local normalized_line=""
    local normalized_target=""
    local target_type=""

    if ! normalized_line="$("${PYTHON_BINARY}" "${TEMP_DIR}/checker.py" \
        --target "${candidate}" --type auto --normalize-only 2>&1)"; then
        warn "Invalid target '${candidate}': ${normalized_line}"
        return 1
    fi

    IFS=$'\t' read -r normalized_target target_type <<< "${normalized_line}"
    if grep -Fqx -- "${normalized_target}"$'\t'"${target_type}" "${TARGETS_FILE}"; then
        warn "Skipping duplicate target: ${normalized_target}"
        return 0
    fi

    printf '%s\t%s\n' "${normalized_target}" "${target_type}" >> "${TARGETS_FILE}"
    if [[ "${quiet}" != "1" ]]; then
        log "Added ${target_type}: ${normalized_target}"
    fi
}

add_targets_from_csv() {
    local raw_targets="$1"
    local snapshot="${TEMP_DIR}/targets-before-csv.tsv"
    local candidate=""
    local found_candidate=0
    local invalid_candidate=0
    local normalized_target=""
    local target_type=""
    local -a candidates=()

    cp -p "${TARGETS_FILE}" "${snapshot}"
    IFS=',' read -r -a candidates <<< "${raw_targets}"
    for candidate in "${candidates[@]}"; do
        [[ -n "${candidate//[[:space:]]/}" ]] || continue
        found_candidate=1
        if ! add_target "${candidate}" 1; then
            invalid_candidate=1
        fi
    done

    if [[ "${found_candidate}" != "1" ]]; then
        cp -p "${snapshot}" "${TARGETS_FILE}"
        return 2
    fi
    if [[ "${invalid_candidate}" != "0" ]]; then
        cp -p "${snapshot}" "${TARGETS_FILE}"
        return 1
    fi

    while IFS=$'\t' read -r normalized_target target_type; do
        if ! grep -Fqx -- "${normalized_target}"$'\t'"${target_type}" "${snapshot}"; then
            log "Added ${target_type}: ${normalized_target}"
        fi
    done < "${TARGETS_FILE}"
    return 0
}

load_existing_targets() {
    local extracted_targets="${TEMP_DIR}/existing-targets.txt"
    local candidate=""

    [[ -f "${INSTALL_CONFIG_PATH}" ]] || return 0

    if ! "${PYTHON_BINARY}" - "${INSTALL_CONFIG_PATH}" > "${extracted_targets}" <<'PY'
import json
import sys

path = sys.argv[1]
with open(path, "r", encoding="utf-8") as source:
    config = json.load(source)

targets = config.get("targets", [])
if not isinstance(targets, list):
    raise ValueError("Existing configuration field 'targets' must be a list")

for index, item in enumerate(targets):
    if not isinstance(item, dict) or not isinstance(item.get("target"), str):
        raise ValueError(f"Existing target at index {index} is invalid")
    print(item["target"])
PY
    then
        die "Could not read existing targets from ${INSTALL_CONFIG_PATH}."
    fi

    while IFS= read -r candidate; do
        [[ -n "${candidate}" ]] || continue
        add_target "${candidate}" 1 || die \
            "Existing configuration contains an invalid target: ${candidate}"
    done < "${extracted_targets}"
}

display_existing_targets() {
    local target=""
    local target_type=""
    local type_label=""

    printf '\nExisting monitored targets:\n' > /dev/tty
    while IFS=$'\t' read -r target target_type; do
        if [[ "${target_type}" == "ip" ]]; then
            type_label="IP address"
        else
            type_label="domain"
        fi
        printf '  - %s (%s)\n' "${target}" "${type_label}" > /dev/tty
    done < "${TARGETS_FILE}"
    printf '\n' > /dev/tty
}

prompt_for_csv_targets() {
    local prompt="$1"
    local raw_targets=""

    while true; do
        read -r -p "${prompt}" raw_targets < /dev/tty || die \
            "Could not read from /dev/tty."

        if [[ -z "${raw_targets//[[:space:],]/}" ]]; then
            warn "Enter at least one IP address or domain."
            continue
        fi
        if add_targets_from_csv "${raw_targets}"; then
            return
        fi
        warn "At least one entry was invalid. Correct the comma-separated list and try again."
    done
}

collect_targets_from_environment() {
    add_targets_from_csv "${BLACKLIST_TARGETS}" || die \
        "BLACKLIST_TARGETS must contain valid comma-separated IP addresses or domains."
}

collect_targets_interactively() {
    local answer=""

    [[ -r /dev/tty && -w /dev/tty ]] || die \
        "No interactive terminal is available. Set BLACKLIST_TARGETS to a comma-separated list."

    if [[ ! -s "${TARGETS_FILE}" ]]; then
        printf '\nConfigure the public mail-server IP addresses and sender domains to monitor.\n' > /dev/tty
        printf 'Separate multiple entries with commas. Spaces around commas are ignored.\n\n' > /dev/tty
        prompt_for_csv_targets 'IP addresses or domains: '
        return
    fi

    display_existing_targets
    while true; do
        read -r -p 'Add more IP addresses or domains? [y/N]: ' answer < /dev/tty || die \
            "Could not read from /dev/tty."
        case "${answer,,}" in
            "")
                log "Keeping the existing monitored targets."
                return
                ;;
            y|yes|j|ja)
                prompt_for_csv_targets 'Additional IP addresses or domains (comma-separated): '
                return
                ;;
            n|no|nein)
                log "Keeping the existing monitored targets."
                return
                ;;
            *)
                warn "Answer yes or no."
                ;;
        esac
    done
}

collect_targets() {
    load_existing_targets

    if [[ -n "${BLACKLIST_TARGETS:-}" ]]; then
        collect_targets_from_environment
    else
        collect_targets_interactively
    fi

    [[ -s "${TARGETS_FILE}" ]] || die "No valid monitoring targets were configured."
}

render_configuration() {
    local default_config="${TEMP_DIR}/default-config.json"
    local existing_config=""
    local rendered_config="${TEMP_DIR}/blacklist-checker.json"

    if [[ -f "${INSTALL_CONFIG_PATH}" ]]; then
        cp -p "${INSTALL_CONFIG_PATH}" "${TEMP_DIR}/existing-config.json"
        existing_config="${TEMP_DIR}/existing-config.json"
        log "Merging new provider definitions while preserving local DNSBL settings."
    fi

    "${PYTHON_BINARY}" - "${default_config}" "${existing_config}" \
        "${TARGETS_FILE}" "${rendered_config}" "${DISABLE_SPAMHAUS}" <<'PY'
import json
import sys
from pathlib import Path

default_path = Path(sys.argv[1])
existing_path = Path(sys.argv[2]) if sys.argv[2] else None
targets_path = Path(sys.argv[3])
output_path = Path(sys.argv[4])
disable_spamhaus = sys.argv[5] == "1"

with default_path.open("r", encoding="utf-8") as source:
    config = json.load(source)

if existing_path is not None:
    with existing_path.open("r", encoding="utf-8") as source:
        existing = json.load(source)

    for key, value in existing.items():
        if key not in {"targets", "zones"}:
            config[key] = value

    existing_zones = existing.get("zones", [])
    if not isinstance(existing_zones, list):
        raise ValueError("Existing configuration field 'zones' must be a list")

    matched_existing = set()
    merged_zones = []
    for default_zone in config.get("zones", []):
        match_index = None
        default_id = default_zone.get("id")
        default_name = default_zone.get("zone")
        for index, existing_zone in enumerate(existing_zones):
            if not isinstance(existing_zone, dict):
                continue
            same_id = default_id and existing_zone.get("id") == default_id
            same_zone = default_name and existing_zone.get("zone") == default_name
            if same_id or same_zone:
                match_index = index
                break

        if match_index is None:
            merged_zones.append(default_zone)
            continue

        merged_zone = dict(default_zone)
        merged_zone.update(existing_zones[match_index])
        merged_zone["id"] = default_zone.get("id", merged_zone.get("id"))
        merged_zones.append(merged_zone)
        matched_existing.add(match_index)

    merged_zones.extend(
        zone for index, zone in enumerate(existing_zones)
        if index not in matched_existing
    )
    config["zones"] = merged_zones

if disable_spamhaus:
    for zone in config.get("zones", []):
        if zone.get("id") not in {"spamhaus-zen", "spamhaus-dbl"}:
            continue
        if not str(zone.get("zone", "")).endswith(".spamhaus.org"):
            continue
        zone["enabled"] = False

targets = []
for line in targets_path.read_text(encoding="utf-8").splitlines():
    target, target_type = line.split("\t", 1)
    targets.append({"target": target, "type": target_type})

config["targets"] = targets
with output_path.open("w", encoding="utf-8") as destination:
    json.dump(config, destination, ensure_ascii=False, indent=2)
    destination.write("\n")
PY

    "${PYTHON_BINARY}" "${TEMP_DIR}/checker.py" --discover \
        --config "${rendered_config}" >/dev/null
}

backup_file() {
    local path="$1"
    local timestamp="$2"
    if [[ -f "${path}" && ! -e "${path}.bak.${timestamp}" ]]; then
        cp -a "${path}" "${path}.bak.${timestamp}"
    fi
}

ensure_agent_settings() {
    local timestamp="$1"
    local current_timeout=""

    current_timeout="$(awk -F= '
        /^[[:space:]]*Timeout[[:space:]]*=/ {
            value=$2
            gsub(/[[:space:]]/, "", value)
        }
        END { print value }
    ' "${AGENT_CONFIG}")"

    if [[ ! "${current_timeout}" =~ ^[0-9]+$ || "${current_timeout}" -lt "${MINIMUM_AGENT_TIMEOUT}" ]]; then
        backup_file "${AGENT_CONFIG}" "${timestamp}"
        if grep -Eq '^[[:space:]]*Timeout[[:space:]]*=' "${AGENT_CONFIG}"; then
            sed -i -E "s/^[[:space:]]*Timeout[[:space:]]*=.*/Timeout=${MINIMUM_AGENT_TIMEOUT}/" "${AGENT_CONFIG}"
        else
            printf '\n# Required by blacklist-zabbix-monitoring\nTimeout=%s\n' \
                "${MINIMUM_AGENT_TIMEOUT}" >> "${AGENT_CONFIG}"
        fi
        log "Set the Zabbix Agent timeout to ${MINIMUM_AGENT_TIMEOUT} seconds."
    fi

    if ! grep -Fq "${AGENT_INCLUDE_DIR}/" "${AGENT_CONFIG}"; then
        backup_file "${AGENT_CONFIG}" "${timestamp}"
        printf '\n# Added by blacklist-zabbix-monitoring\nInclude=%s/*.conf\n' \
            "${AGENT_INCLUDE_DIR}" >> "${AGENT_CONFIG}"
        log "Enabled the Zabbix Agent include directory."
    fi
}

install_files() {
    local timestamp=""
    local userparameter_path="${AGENT_INCLUDE_DIR}/blacklist-checker.conf"

    timestamp="$(date -u +%Y%m%dT%H%M%SZ)"
    install -d -o root -g root -m 0755 /usr/local/libexec
    install -d -o root -g root -m 0755 "${AGENT_INCLUDE_DIR}"
    install -d -o root -g root -m 0755 "${INSTALL_SHARE_DIR}"

    backup_file "${INSTALL_SCRIPT_PATH}" "${timestamp}"
    backup_file "${INSTALL_CONFIG_PATH}" "${timestamp}"
    backup_file "${userparameter_path}" "${timestamp}"

    sed "s|/usr/bin/python3|${PYTHON_BINARY}|g" \
        "${TEMP_DIR}/userparameter.conf" > "${TEMP_DIR}/rendered-userparameter.conf"

    install -o root -g root -m 0755 "${TEMP_DIR}/checker.py" "${INSTALL_SCRIPT_PATH}"
    install -o root -g zabbix -m 0640 "${TEMP_DIR}/blacklist-checker.json" "${INSTALL_CONFIG_PATH}"
    install -o root -g root -m 0644 "${TEMP_DIR}/rendered-userparameter.conf" "${userparameter_path}"
    install -o root -g root -m 0644 "${TEMP_DIR}/template.yaml" \
        "${INSTALL_SHARE_DIR}/zabbix_template_mail_reputation_dnsbl.yaml"

    ensure_agent_settings "${timestamp}"
}

verify_and_restart() {
    local discovery_output=""

    if command -v runuser >/dev/null 2>&1; then
        discovery_output="$(runuser -u zabbix -- "${PYTHON_BINARY}" "${INSTALL_SCRIPT_PATH}" \
            --discover --config "${INSTALL_CONFIG_PATH}")" || die \
            "The zabbix user cannot execute the discovery check."
    elif command -v su >/dev/null 2>&1; then
        discovery_output="$(su -s /bin/sh zabbix -c \
            "${PYTHON_BINARY} ${INSTALL_SCRIPT_PATH} --discover --config ${INSTALL_CONFIG_PATH}")" || die \
            "The zabbix user cannot execute the discovery check."
    else
        die "runuser or su is required to verify the check as the zabbix user."
    fi

    if [[ "${BLACKLIST_SKIP_SERVICE_RESTART:-0}" == "1" ]]; then
        warn "Skipping the service restart because BLACKLIST_SKIP_SERVICE_RESTART=1."
    elif command -v systemctl >/dev/null 2>&1; then
        systemctl restart "${AGENT_SERVICE}"
        systemctl is-active --quiet "${AGENT_SERVICE}" || die \
            "${AGENT_SERVICE} did not start successfully. Check its journal."
    elif command -v service >/dev/null 2>&1; then
        service "${AGENT_SERVICE}" restart
    else
        die "No supported service manager was found; restart ${AGENT_SERVICE} manually."
    fi

    log "Discovery test succeeded: ${discovery_output}"
}

print_summary() {
    printf '\nInstallation completed successfully.\n\n'
    if [[ "${DISABLE_SPAMHAUS}" == "1" ]]; then
        warn "Spamhaus ZEN and DBL are disabled because the configured resolver was rejected by Spamhaus."
    fi
    printf 'Installed checker: %s\n' "${INSTALL_SCRIPT_PATH}"
    printf 'Installed configuration: %s\n' "${INSTALL_CONFIG_PATH}"
    printf 'Installed Zabbix template: %s\n' \
        "${INSTALL_SHARE_DIR}/zabbix_template_mail_reputation_dnsbl.yaml"
    printf '\nNext steps:\n'
    printf '  1. Import the YAML template into the Zabbix frontend.\n'
    printf '  2. Link "Template Mail Reputation by DNSBL" to this host.\n'
    printf '  3. Wait for discovery or run "Execute now" on blacklist.discovery.\n'
    printf '\nThe template can also be downloaded from:\n'
    printf '  %s/templates/zabbix_template_mail_reputation_dnsbl.yaml\n' "${RAW_BASE}"
}

main() {
    require_root
    install_dependencies
    PYTHON_BINARY="$(command -v python3)"
    detect_agent
    stage_repository_files
    collect_targets
    detect_spamhaus_access
    render_configuration
    install_files
    verify_and_restart
    print_summary
}

main "$@"
