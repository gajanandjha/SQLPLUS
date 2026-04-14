#!/usr/bin/env bash
#
# sqlplus.sh — Pure-bash Oracle SQL*Plus client
# Implements Oracle TNS/TTI wire protocol using only bash, openssl, and xxd.
# No C or Java libraries required.
#
# Usage:
#   ./sqlplus.sh user/pass@host:port:SID
#   ./sqlplus.sh user/pass@host:port/service_name
#   ./sqlplus.sh /nolog
#
set -o pipefail

# =====================================================================
#  DEPENDENCY CHECK
# =====================================================================
_check_deps() {
    local missing=""

    # bash /dev/tcp support
    if ! (echo >/dev/tcp/127.0.0.1/1 2>/dev/null; true) 2>/dev/null &&
       ! bash -c ': 2>/dev/null' 2>/dev/null; then
        if [[ ! -e /dev/tcp ]]; then
            :  # /dev/tcp is virtual, can't stat it — test at connect time
        fi
    fi

    # openssl binary
    if ! command -v openssl &>/dev/null; then
        missing+="  openssl  - required for all cryptographic operations (AES, SHA, MD5, DES)\n"
        missing+="             Install: apt install openssl / yum install openssl\n"
    else
        local ossl_ver
        ossl_ver=$(openssl version 2>/dev/null)

        # openssl dgst (SHA-1, SHA-512, MD5)
        if ! echo -n "00" | xxd -r -p | openssl dgst -sha1 &>/dev/null; then
            missing+="  openssl dgst -sha1  - required for SHA-1 hashing\n"
        fi
        if ! echo -n "00" | xxd -r -p | openssl dgst -sha512 &>/dev/null; then
            missing+="  openssl dgst -sha512  - required for SHA-512 hashing\n"
        fi
        if ! echo -n "00" | xxd -r -p | openssl dgst -md5 &>/dev/null; then
            missing+="  openssl dgst -md5  - required for MD5 hashing\n"
        fi

        # openssl enc (AES-CBC, DES-ECB)
        if ! echo -n "00000000000000000000000000000000" | xxd -r -p | \
             openssl enc -aes-128-cbc -nosalt -K 00000000000000000000000000000000 \
             -iv 00000000000000000000000000000000 &>/dev/null; then
            missing+="  openssl enc -aes-*-cbc  - required for AES encryption/decryption\n"
        fi

        # DES-ECB (may need -provider legacy on OpenSSL 3.x)
        HAS_DES=0
        if echo -n "0000000000000000" | xxd -r -p | \
           openssl enc -des-ecb -nosalt -nopad -K 0000000000000000 \
           -provider legacy -provider default &>/dev/null 2>&1; then
            HAS_DES=1
        elif echo -n "0000000000000000" | xxd -r -p | \
             openssl enc -des-ecb -nosalt -nopad -K 0000000000000000 &>/dev/null 2>&1; then
            HAS_DES=1
        fi
        if (( HAS_DES == 0 )); then
            missing+="  openssl enc -des-ecb  - required for DES key derivation in O5Logon auth\n"
            missing+="             On OpenSSL 3.x, DES requires the legacy provider.\n"
            missing+="             Check: openssl list -cipher-algorithms | grep -i des\n"
        fi

        # openssl rand
        if ! openssl rand -hex 4 &>/dev/null; then
            missing+="  openssl rand -hex  - required for generating random nonces\n"
        fi

        # PBKDF2: try openssl kdf first, then perl fallback
        HAS_PBKDF2=0
        if openssl kdf -keylen 16 -kdfopt digest:SHA1 -kdfopt iter:1 \
           -kdfopt pass:x -kdfopt hexsalt:00 PBKDF2 &>/dev/null 2>&1; then
            HAS_PBKDF2=1
        elif command -v perl &>/dev/null; then
            if perl -MDigest::SHA=hmac_sha1 -e '1' &>/dev/null 2>&1; then
                HAS_PBKDF2=1
            else
                missing+="  perl Digest::SHA  - Digest::SHA core module not found\n"
                missing+="             PBKDF2 requires either openssl kdf (OpenSSL 3.x) or perl with Digest::SHA\n"
            fi
        else
            missing+="  PBKDF2 support  - no supported PBKDF2 method found\n"
            missing+="             Need one of: openssl kdf (OpenSSL 3.x) or perl with Digest::SHA\n"
            missing+="             Install: apt install perl / yum install perl\n"
        fi
    fi

    # xxd binary
    if ! command -v xxd &>/dev/null; then
        missing+="  xxd  - required for hex-to-binary and binary-to-hex conversion\n"
        missing+="         Install: apt install xxd / yum install vim-common\n"
    fi

    # dd binary
    if ! command -v dd &>/dev/null; then
        missing+="  dd  - required for fixed-length binary socket reads\n"
        missing+="        Install: apt install coreutils / yum install coreutils\n"
    fi

    # sed (used in crypto output parsing)
    if ! command -v sed &>/dev/null; then
        missing+="  sed  - required for text processing\n"
        missing+="         Install: apt install sed / yum install sed\n"
    fi

    if [[ -n "$missing" ]]; then
        echo "ERROR: Missing required dependencies:" >&2
        echo -e "$missing" >&2
        echo "Detected environment:" >&2
        echo "  bash:    ${BASH_VERSION:-unknown}" >&2
        echo "  OS:      $(uname -s -r 2>/dev/null || echo unknown)" >&2
        if command -v openssl &>/dev/null; then
            echo "  openssl: $(openssl version 2>/dev/null || echo 'not found')" >&2
        fi
        exit 1
    fi
}
_check_deps
unset -f _check_deps

# =====================================================================
#  CONSTANTS
# =====================================================================
readonly TNS_HDR_SIZE=8
readonly TNS_CONNECT_HDR=70
readonly TNS_PKT_CONNECT=1
readonly TNS_PKT_ACCEPT=2
readonly TNS_PKT_REFUSE=4
readonly TNS_PKT_DATA=6
readonly TNS_PKT_RESEND=11
readonly TNS_PKT_MARKER=12

readonly TTI_FUN=3
readonly TTI_OER=4
readonly TTI_RXH=6
readonly TTI_RXD=7
readonly TTI_RPA=8
readonly TTI_DCB=16
readonly TTI_BVC=21

readonly TTI_FUNC_OFETCH=5
readonly TTI_FUNC_OCLOSE=8
readonly TTI_FUNC_OLOGOFF=9
readonly TTI_FUNC_OCOMMIT=14
readonly TTI_FUNC_OROLLBACK=15
readonly TTI_FUNC_OALL8=94
readonly TTI_FUNC_OAUTH=115
readonly TTI_FUNC_OSESSKEY=118

readonly OALL_PARSE=0x0001
readonly OALL_BIND=0x0008
readonly OALL_EXECUTE=0x0020
readonly OALL_FETCH=0x0040
readonly OALL_NPL=0x8000

readonly SQL_SELECT=1
readonly SQL_INSERT=2
readonly SQL_UPDATE=3
readonly SQL_DELETE=4
readonly SQL_PLSQL=5
readonly SQL_OTHER=6
readonly SQL_ALTER_SESSION=7
readonly SQL_CALL=8

readonly VTYPE_ORCL7=2361
readonly VTYPE_SSH1=6949
readonly VTYPE_NTV=7809
readonly VTYPE_SMD5=59694
readonly VTYPE_MD5=40674
readonly VTYPE_SH1=45394
readonly VTYPE_SHA512=18453

# Protocol data blobs (from ojdbc7 traces)
readonly TTIDTY_DATA="021f001f000126060100001a0101070101010101010029900307030001004f013704010000001c00000920013b070201000000000180000000415a800000000000000000000100010001000000020002000a00000008000800010000000c000c000a0000001700170001000000180018000100000019001900010000001a001a00010000001b001b00010000001c001c00010000001d001d00010000001e001e00010000001f001f0001000000200020000100000021002100010000000a000a00010000000b000b00010000002800280001000000290029000100000075007500010000007800780001000001220122000100000123012300010000012401240001000001250125000100000126012600010000012a012a00010000012b012b00010000012c012c00010000012d012d00010000012e012e00010000012f012f000100000130013000010000013101310001000001320132000100000133013300010000013401340001000001350135000100000136013600010000013701370001000001380138000100000139013900010000013b013b00010000013c013c00010000013d013d00010000013e013e00010000013f013f000100000140014000010000014101410001000001420142000100000143014300010000014701470001000001480148000100000149014900010000014b014b00010000014d014d00010000014e014e00010000014f014f000100000150015000010000015101510001000001520152000100000153015300010000015401540001000001550155000100000156015600010000015701570001000001580158000100000159015900010000015a015a00010000015c015c00010000015d015d00010000016201620001000001630163000100000167016700010000016b016b00010000017c017c00010000017d017d00010000017e017e00010000017f017f00010000018001800001000001810181000100000182018200010000018301830001000001840184000100000185018500010000018601860001000001870187000100000189018900010000018a018a00010000018b018b00010000018c018c00010000018d018d00010000018e018e00010000018f018f00010000019001900001000001910191000100000194019400010000019501950001000001960196000100000197019700010000019d019d00010000019e019e00010000019f019f0001000001a001a00001000001a101a10001000001a201a20001000001a301a30001000001a401a40001000001a501a50001000001a601a60001000001a701a70001000001a801a80001000001a901a90001000001aa01aa0001000001ab01ab0001000001ad01ad0001000001ae01ae0001000001af01af0001000001b001b00001000001b101b10001000001c101c10001000001c201c20001000001c601c60001000001c701c70001000001c801c80001000001c901c90001000001ca01ca0001000001cb01cb0001000001cc01cc0001000001cd01cd0001000001ce01ce0001000001cf01cf0001000001d201d20001000001d301d30001000001d401d40001000001d501d50001000001d601d60001000001d701d70001000001d801d80001000001d901d90001000001da01da0001000001db01db0001000001dc01dc0001000001dd01dd0001000001de01de0001000001df01df0001000001e001e00001000001e101e10001000001e201e20001000001e301e30001000001e401e40001000001e501e50001000001e601e60001000001ea01ea0001000001eb01eb0001000001ec01ec0001000001ed01ed0001000001ee01ee0001000001ef01ef0001000001f001f00001000001f201f20001000001f301f30001000001f401f40001000001f501f50001000001f601f60001000001fd01fd0001000001fe01fe0001000002010201000100000202020200010000020402040001000002050205000100000206020600010000020702070001000002080208000100000209020900010000020a020a00010000020b020b00010000020c020c00010000020d020d00010000020e020e00010000020f020f000100000210021000010000021102110001000002120212000100000213021300010000021402140001000002150215000100000216021600010000021702170001000002180218000100000219021900010000021a021a00010000021b021b00010000021c021c00010000021d021d00010000021e021e00010000021f021f0001000002300230000100000235023500010000023c023c00010000023d023d00010000023e023e00010000023f023f000100000240024000010000024202420001000002330233000100000234023400010000024302430001000002440244000100000245024500010000024602460001000002470247000100000248024800010000024902490001000000030002000a000000040002000a0000000500010001000000060002000a000000070002000a00000009000100010000000d0000000e0000000f001700010000001000000011000000120000001300000014000000150000001600000027007800010000003a000000440002000a00000045000000460000004a0000004c0000005b0002000a0000005e000100010000005f001700010000006000600001000000610060000100000064006400010000006500650001000000660066000100000068000b0001000000690000006a006a00010000006c006d00010000006d006d00010000006e006f00010000006f006f0001000000700070000100000071007100010000007200720001000000730073000100000074006600010000007600000077000000790000007a0000007b00000088000000920092000100000093000000980002000a000000990002000a0000009a0002000a0000009b000100010000009c000c000a000000ac0002000a000000b200b20001000000b300b30001000000b400b40001000000b500b50001000000b600b60001000000b700b70001000000b8000c000a000000b900b90001000000ba00ba0001000000bb00bb0001000000bc00bc0001000000bd00bd0001000000be00be0001000000bf000000c0000000c300700001000000c400710001000000c500720001000000d000d00001000000d1000000e700e70001000000e800e70001000000e900e90001000000f1006d0001000002030000024e024e00010000024f024f00010000025002500001000002650265000100000266026600010000026702670001000002680268000100000263026300010000025102510001000002520252000100000253025300010000025402540001000002550255000100000256025600010000025702570001000002580258000100000259025900010000025a025a00010000025b025b00010000025c025c00010000025d025d00010000026e026e00010000026f026f000100000270027000010000027102710001000002720272000100000273027300010000027402740001000002750275000100000276027600010000027702770001000002780278000100000000"

readonly ANO_DATA="deadbeef00950a2000000004000004000300000000000400050a20000000080001090909090909090900120001deadbeef00030000000400040001000200030001000300000000000400050a20000000020003e0e100020006fcff0002000200000000000400050a200000000c00010001080a0603020b0c0f10110003000200000000000400050a20000000060001000103040506"

# =====================================================================
#  GLOBAL STATE
# =====================================================================
SOCK_FD=3
CONNECTED=0
LARGE_SDU=0
SDU=8192
TDU=2097152
COMPRESSED=0
TTC_VERSION=0
SEQ_NUM=0
CURSOR_ID=0
CONN_HOST="" CONN_PORT=0 CONN_SID="" CONN_USER="" CONN_PASS=""
USE_SID=1
ORA_ERROR=0
ORA_ERRMSG=""

# Buffers (hex strings)
SEND_BUF=""
RECV_BUF=""
RECV_POS=0

# Return value register (avoids subshell for state-preserving reads)
R=""

# Temp directory for socket I/O (avoids subshell fd inheritance issues)
_TMPDIR=$(mktemp -d)
trap 'rm -rf "$_TMPDIR" 2>/dev/null' EXIT

# Result set storage
declare -a COL_NAMES=()
declare -a COL_TYPES=()
declare -a COL_WIDTHS=()
NCOLS=0
declare -a ROW_DATA=()
NROWS=0
FETCH_COMPLETE=0
ROWS_AFFECTED=0

# BVC state
BVC_FOUND=0
declare -a BVC_BITS=()
declare -a PREV_ROW=()

# Formatting (SET options)
OPT_LINESIZE=120
OPT_PAGESIZE=20
OPT_COLSEP="|"
OPT_PADDING=1
OPT_HEADING=1
OPT_FEEDBACK=1
OPT_TIMING=0
OPT_WRAP=1

# =====================================================================
#  UTILITY FUNCTIONS
# =====================================================================
die() { echo "ERROR: $*" >&2; }

str_to_hex() {
    printf '%s' "$1" | xxd -p | tr -d '\n'
}

hex_to_str() {
    echo -n "$1" | xxd -r -p 2>/dev/null | tr -d '\0'
}

hex_xor() {
    local a="$1" b="$2"
    local len=${#a}
    local result=""
    for (( i=0; i<len; i+=2 )); do
        local va=$((16#${a:i:2}))
        local vb=$((16#${b:i:2}))
        result+=$(printf '%02x' $(( va ^ vb )))
    done
    echo "$result"
}

toupper_str() {
    echo "$1" | tr '[:lower:]' '[:upper:]'
}

# =====================================================================
#  SOCKET I/O
# =====================================================================
sock_open() {
    local host="$1" port="$2"
    eval "exec $SOCK_FD<>/dev/tcp/$host/$port" 2>/dev/null
}

sock_close() {
    eval "exec $SOCK_FD<&-" 2>/dev/null
    eval "exec $SOCK_FD>&-" 2>/dev/null
}

sock_send() {
    local tmpf="$_TMPDIR/send"
    echo -n "$1" | xxd -r -p > "$tmpf"
    eval "cat '$tmpf' >&$SOCK_FD"
}

_sock_recv() {
    local n=$1
    local tmpf="$_TMPDIR/recv"
    eval "dd bs=$n count=1 <&$SOCK_FD" >"$tmpf" 2>/dev/null
    R=$(xxd -p "$tmpf" | tr -d '\n')
    [[ -z "$R" ]] && return 1
    return 0
}

# =====================================================================
#  TNS LAYER
# =====================================================================
tns_write() {
    SEND_BUF+="$1"
}

tns_flush() {
    [[ -z "$SEND_BUF" ]] && return 0
    local data_len=$(( ${#SEND_BUF} / 2 ))
    local total=$((8 + 2 + data_len))
    local hdr
    if (( LARGE_SDU )); then
        hdr=$(printf '%08x' $total)
    else
        hdr=$(printf '%04x0000' $total)
    fi
    hdr+="0620"  # type=DATA, flags=0x20
    hdr+="00000000"  # bytes 6-7 + 2 data flags
    sock_send "${hdr}${SEND_BUF}"
    SEND_BUF=""
}

_tns_send_raw_data() {
    local payload="$1"
    local plen=$(( ${#payload} / 2 ))
    local total=$((8 + 2 + plen))
    local hdr
    if (( LARGE_SDU )); then
        hdr=$(printf '%08x' $total)
    else
        hdr=$(printf '%04x0000' $total)
    fi
    hdr+="060000000000"  # type=DATA, no extra flags, data flags=0000
    sock_send "${hdr}${payload}"
}

_tns_send_packet() {
    local ptype=$1 payload="$2"
    local plen=$(( ${#payload} / 2 ))
    local total=$((8 + plen))
    local hdr
    if (( LARGE_SDU )); then
        hdr=$(printf '%08x' $total)
    else
        hdr=$(printf '%04x0000' $total)
    fi
    hdr+=$(printf '%02x00' $ptype)
    hdr+="0000"
    sock_send "${hdr}${payload}"
}

_tns_fill_read() {
    _sock_recv 8 || return 1
    local hdr="$R"
    local pkt_len pkt_type
    if (( LARGE_SDU )); then
        pkt_len=$((16#${hdr:0:8}))
    else
        pkt_len=$((16#${hdr:0:4}))
    fi
    pkt_type=$((16#${hdr:8:2}))
    local payload_len=$((pkt_len - 8))
    if (( payload_len < 0 )); then payload_len=0; fi

    if (( payload_len > 0 )); then
        _sock_recv $payload_len || return 1
        RECV_BUF="$R"
    else
        RECV_BUF=""
    fi
    RECV_POS=0

    if (( pkt_type == TNS_PKT_DATA && payload_len >= 2 )); then
        RECV_POS=4
    fi

    if (( pkt_type == TNS_PKT_MARKER )); then
        _tns_send_packet $TNS_PKT_MARKER "010002"
        _tns_fill_read
        return $?
    fi

    if (( pkt_type != TNS_PKT_DATA )); then return 1; fi
    return 0
}

tns_read() {
    local n=$1
    local hex_needed=$((n * 2))
    local result=""
    local remaining=$hex_needed
    while (( remaining > 0 )); do
        local avail=$(( ${#RECV_BUF} - RECV_POS ))
        if (( avail <= 0 )); then
            _tns_fill_read || return 1
            avail=$(( ${#RECV_BUF} - RECV_POS ))
            if (( avail <= 0 )); then return 1; fi
        fi
        local take=$remaining
        if (( take > avail )); then take=$avail; fi
        local chunk="${RECV_BUF:$RECV_POS:$take}"
        result+="$chunk"
        RECV_POS=$((RECV_POS + take))
        remaining=$((remaining - take))
    done
    R="$result"
    return 0
}

tns_read_byte() {
    local avail=$(( ${#RECV_BUF} - RECV_POS ))
    if (( avail < 2 )); then
        _tns_fill_read || return 1
    fi
    R=$((16#${RECV_BUF:$RECV_POS:2}))
    RECV_POS=$((RECV_POS + 2))
    return 0
}

tns_connect() {
    local host="$1" port=$2 connect_id="$3" use_sid=$4
    local id_key="SERVICE_NAME"
    if (( use_sid )); then id_key="SID"; fi
    local conn_str="(DESCRIPTION=(CONNECT_DATA=(${id_key}=${connect_id})(CID=(PROGRAM=OraC)(HOST=orac)(USER=orac)))(ADDRESS=(PROTOCOL=TCP)(HOST=${host})(PORT=${port})))"
    local cs_hex
    cs_hex=$(str_to_hex "$conn_str")
    local cs_len=$(( ${#cs_hex} / 2 ))

    sock_open "$host" "$port" || { die "Cannot connect to $host:$port"; return 1; }

    # Build 70-byte connect header + connect string
    local pkt=""
    local total=$((TNS_CONNECT_HDR + cs_len))
    pkt+=$(printf '%04x0000' $total)  # length (16-bit) + checksum
    pkt+="0100"                       # type=CONNECT, flags=0
    pkt+="0000"                       # bytes 6-7
    pkt+="013b"                       # version 315
    pkt+="012c"                       # compatible 300
    pkt+="0c41"                       # service options
    local sdu16=$SDU
    if (( sdu16 > 0xFFFF )); then sdu16=0xFFFF; fi
    local tdu16=$TDU
    if (( tdu16 > 0xFFFF )); then tdu16=0xFFFF; fi
    pkt+=$(printf '%04x' $sdu16)      # SDU 16-bit
    pkt+=$(printf '%04x' $tdu16)      # TDU 16-bit
    pkt+="4f98"                       # NT characteristics
    # bytes 20-21: zero (memset)
    pkt+="0000"
    pkt+="0001"                       # max packets before ACK
    pkt+=$(printf '%04x' $cs_len)     # connect string length
    pkt+=$(printf '%04x' $TNS_CONNECT_HDR) # offset to connect data
    pkt+="00000000"                   # bytes 28-31
    pkt+="8181"                       # ANO flags
    # bytes 34-57: zeros (24 bytes = 48 hex chars)
    pkt+=$(printf '%048x' 0)
    # bytes 58-61: 32-bit SDU
    pkt+=$(printf '%08x' $SDU)
    # bytes 62-65: 32-bit TDU
    pkt+=$(printf '%08x' $TDU)
    # bytes 66-69: zeros (4 bytes)
    pkt+="00000000"
    # connect string
    pkt+="$cs_hex"

    sock_send "$pkt"

    local resend_attempts=0
    while true; do
        _sock_recv 8 || { die "No response from server"; sock_close; return 1; }
        local hdr="$R"
        local resp_len=$((16#${hdr:0:4}))
        local resp_type=$((16#${hdr:8:2}))
        local payload_len=$((resp_len - 8))
        if (( payload_len < 0 )); then payload_len=0; fi
        local resp=""
        if (( payload_len > 0 )); then
            _sock_recv $payload_len || { die "Failed to read response"; sock_close; return 1; }
            resp="$R"
        fi

        if (( resp_type == TNS_PKT_RESEND )); then
            resend_attempts=$((resend_attempts + 1))
            if (( resend_attempts > 3 )); then die "Too many RESEND"; sock_close; return 1; fi
            sock_send "$pkt"
            continue
        fi

        if (( resp_type == TNS_PKT_REFUSE )); then
            local msg=""
            if (( payload_len >= 8 )); then
                local rdata_len=$((16#${resp:4:4}))
                if (( rdata_len > 0 )); then
                    msg=$(hex_to_str "${resp:8}")
                fi
            fi
            die "Connection refused: $msg"; sock_close; return 1
        fi

        if (( resp_type != TNS_PKT_ACCEPT )); then
            die "Unexpected packet type $resp_type"; sock_close; return 1
        fi

        # Parse ACCEPT
        local full="${hdr}${resp}"
        local acc_version=$((16#${full:16:4}))  # bytes 8-9 of full packet
        if (( acc_version >= 315 )); then
            LARGE_SDU=1
            SDU=$((16#${full:64:8}))   # bytes 32-35
            TDU=$((16#${full:72:8}))   # bytes 36-39
        else
            LARGE_SDU=0
            SDU=$((16#${full:24:4}))   # bytes 12-13
            TDU=$((16#${full:28:4}))   # bytes 14-15
        fi
        if (( SDU < 512 )); then SDU=512; fi
        if (( TDU < 255 )); then TDU=255; fi

        local flag0=$((16#${full:44:2}))  # byte 22
        local flag1=$((16#${full:46:2}))  # byte 23
        local no_ano=$(( (flag1 & 8) == 8 || (flag0 & 4) == 4 ))

        if (( !no_ano )); then
            _ano_negotiate || { sock_close; return 1; }
        fi

        RECV_BUF=""
        RECV_POS=0
        SEND_BUF=""
        break
    done
    return 0
}

_ano_negotiate() {
    _tns_send_raw_data "$ANO_DATA"
    _sock_recv 8 || { die "ANO: no header"; return 1; }
    local hdr="$R"
    local pkt_len
    if (( LARGE_SDU )); then
        pkt_len=$((16#${hdr:0:8}))
    else
        pkt_len=$((16#${hdr:0:4}))
    fi
    local payload_len=$((pkt_len - 8))
    if (( payload_len < 0 )); then payload_len=0; fi
    if (( payload_len > 0 )); then
        _sock_recv $payload_len || { die "ANO: no payload"; return 1; }
        local resp="$R"
        # Verify DEADBEEF at offset 2 in payload (after 2-byte data flags)
        if [[ "${resp:4:8}" != "deadbeef" ]]; then
            die "ANO negotiation failed"
            return 1
        fi
    fi
    return 0
}

# =====================================================================
#  MARSHAL / UNMARSHAL
# =====================================================================
marshal_ub1() {
    tns_write $(printf '%02x' $(($1 & 0xFF)))
}

_marshal_value() {
    local val=$1 width=$2
    if (( ! COMPRESSED )); then
        local mask_bits=$((width * 8))
        if (( mask_bits >= 64 )); then
            tns_write $(printf "%0$((width*2))x" $val)
        else
            tns_write $(printf "%0$((width*2))x" $((val & ((1 << mask_bits) - 1) )))
        fi
    else
        if (( val == 0 )); then
            tns_write "00"
            return
        fi
        local negative=0
        local abs_val=$val
        if (( val < 0 )); then
            negative=1
            abs_val=$(( -val ))
        fi
        local full
        full=$(printf "%0$((width*2))x" $abs_val)
        # Strip leading zeros
        local stripped="${full#"${full%%[^0]*}"}"
        [[ -z "$stripped" ]] && stripped="00"
        if (( ${#stripped} % 2 )); then stripped="0${stripped}"; fi
        local nbytes=$(( ${#stripped} / 2 ))
        local len_byte=$nbytes
        if (( negative )); then len_byte=$((len_byte | 0x80)); fi
        tns_write $(printf '%02x' $len_byte)
        tns_write "$stripped"
    fi
}

marshal_ub2() { _marshal_value "$1" 2; }
marshal_sb2() { _marshal_value "$1" 2; }
marshal_ub4() { _marshal_value "$1" 4; }
marshal_sb4() { _marshal_value "$1" 4; }
marshal_sb8() { _marshal_value "$1" 8; }
marshal_sword() { marshal_sb4 "$1"; }
marshal_ptr() { marshal_ub1 1; }
marshal_nullptr() { marshal_ub1 0; }

marshal_bytes() {
    [[ -n "$1" ]] && tns_write "$1"
}

marshal_clr() {
    local hex_data="$1"
    local nbytes=$(( ${#hex_data} / 2 ))
    if (( nbytes > 252 )); then
        marshal_ub1 0xFE
        local pos=0
        while (( pos < ${#hex_data} )); do
            local rem=$(( (${#hex_data} - pos) / 2 ))
            local chunk_bytes=$rem
            if (( chunk_bytes > 252 )); then chunk_bytes=252; fi
            marshal_ub1 $chunk_bytes
            tns_write "${hex_data:$pos:$((chunk_bytes*2))}"
            pos=$((pos + chunk_bytes * 2))
        done
        marshal_ub1 0
    else
        marshal_ub1 $nbytes
        if (( nbytes > 0 )); then tns_write "$hex_data"; fi
    fi
}

marshal_kv() {
    local key="$1" val_hex="$2" flag=${3:-0}
    local key_hex
    key_hex=$(str_to_hex "$key")
    local kl=$(( ${#key_hex} / 2 ))
    marshal_ub4 $kl
    marshal_clr "$key_hex"
    local vl=$(( ${#val_hex} / 2 ))
    if (( vl > 0 )); then
        marshal_ub4 $vl
        marshal_clr "$val_hex"
    else
        marshal_ub4 0
    fi
    marshal_ub4 $flag
}

marshal_kv_str() {
    local key="$1" val="$2"
    local val_hex
    val_hex=$(str_to_hex "$val")
    marshal_kv "$key" "$val_hex" 0
}

# Unmarshal
unmarshal_ub1() {
    tns_read_byte || return 1
}

_unmarshal_value() {
    local width=$1
    if (( COMPRESSED )); then
        tns_read_byte || return 1
        local b=$R negative=0
        if (( b & 0x80 )); then
            negative=1
            b=$((b & 0x7F))
        fi
        local nbytes=$b
        if (( nbytes == 0 )); then
            R=0; return 0
        fi
        if (( nbytes > 8 )); then nbytes=8; fi
        tns_read $nbytes || return 1
        local hex_val="$R"
        local val=$((16#$hex_val))
        if (( negative )); then val=$(( -val )); fi
        R=$val
    else
        tns_read $width || return 1
        R=$((16#$R))
    fi
    return 0
}

unmarshal_ub2() { _unmarshal_value 2; }
unmarshal_sb2() { _unmarshal_value 2; }
unmarshal_ub4() { _unmarshal_value 4; }
unmarshal_sb4() { _unmarshal_value 4; }
unmarshal_sb8() { _unmarshal_value 8; }

unmarshal_clr() {
    tns_read_byte || return 1
    local first=$R
    if (( first == 0 )); then
        R=""; return 0
    fi
    if (( first != 0xFE )); then
        tns_read $first || return 1
        return 0
    fi
    local result=""
    while true; do
        tns_read_byte || return 1
        local chunk_len=$R
        if (( chunk_len <= 0 )); then break; fi
        tns_read $chunk_len || return 1
        result+="$R"
    done
    R="$result"
}

unmarshal_dalc() {
    unmarshal_ub4 || return 1
    local total_len=$R
    if (( total_len <= 0 )); then
        R=""; return 0
    fi
    unmarshal_clr
}

unmarshal_text() {
    local max=$1 result=""
    for (( i=0; i<max; i++ )); do
        tns_read_byte || return 1
        if (( R == 0 )); then break; fi
        result+=$(printf '%02x' $R)
    done
    R="$result"
}

unmarshal_skip_bytes() {
    local n=$1
    if (( n > 0 )); then tns_read $n || return 1; fi
}

# =====================================================================
#  PROCESS EOCS
# =====================================================================
process_eocs() {
    unmarshal_ub4 || return 1
    local eocs=$R
    if (( eocs & 0x08 )); then
        unmarshal_sb8 || return 1
    fi
}

# =====================================================================
#  TTI PROTOCOL NEGOTIATION
# =====================================================================
tti_proto_negotiate() {
    # Send TTIPRO: code 1 + version array {6,5,4,3,2,1,0} + client string
    marshal_ub1 1
    marshal_bytes "06050403020100"
    local client_str
    client_str=$(str_to_hex "OraC_TTC-8.2.0")
    client_str+="00"  # null terminator
    marshal_bytes "$client_str"
    tns_flush

    # Read response
    tns_read_byte || { die "TTIPRO: read failed"; return 1; }
    if (( R != 1 )); then die "TTIPRO: bad response code $R"; return 1; fi

    tns_read_byte || return 1
    TTC_VERSION=$R

    tns_read_byte || return 1  # skip

    unmarshal_text 50 || return 1  # server string

    unmarshal_ub2 || return 1
    unmarshal_ub1 || return 1
    unmarshal_ub2 || return 1
    local cset_elems=$R
    if (( cset_elems > 0 )); then unmarshal_skip_bytes $((cset_elems * 5)); fi

    if (( TTC_VERSION >= 5 )); then
        tns_read_byte || return 1; local len_hi=$R
        tns_read_byte || return 1; local len_lo=$R
        local cap_len=$(( (len_hi << 8) | len_lo ))
        if (( cap_len > 0 && cap_len < 4096 )); then unmarshal_skip_bytes $cap_len; fi
    fi
    if (( TTC_VERSION >= 6 )); then
        tns_read_byte || return 1; local rt1=$R
        if (( rt1 > 0 )); then for (( i=0; i<rt1; i++ )); do tns_read_byte; done; fi
        tns_read_byte || return 1; local rt2=$R
        if (( rt2 > 0 )); then for (( i=0; i<rt2; i++ )); do tns_read_byte; done; fi
    fi

    # Drain any remaining bytes from the TTIPRO response packet
    RECV_POS=${#RECV_BUF}
    return 0
}

tti_dty_negotiate() {
    tns_write "$TTIDTY_DATA"
    tns_flush

    tns_read_byte || { die "TTIDTY: read failed"; return 1; }
    local dty_code=$R
    if (( dty_code != 2 )); then
        die "TTIDTY: bad response code $dty_code"
        return 1
    fi

    # Discard rest of server DTY response (matches ojdbc7 behavior)
    RECV_POS=${#RECV_BUF}
    return 0
}

# =====================================================================
#  AUTHENTICATION (O5Logon)
# =====================================================================

# Crypto helpers using openssl CLI
_md5() { echo -n "$1" | xxd -r -p | openssl dgst -md5 2>/dev/null | sed 's/.*= *//'; }
_sha1() { echo -n "$1" | xxd -r -p | openssl dgst -sha1 2>/dev/null | sed 's/.*= *//'; }
_sha512() { echo -n "$1" | xxd -r -p | openssl dgst -sha512 2>/dev/null | sed 's/.*= *//'; }
_random_hex() { openssl rand -hex "$1" 2>/dev/null; }

_aes_decrypt() {
    local key_hex="$1" data_hex="$2" nopad="${3:-}"
    local key_bits=$(( ${#key_hex} * 4 ))
    local iv="00000000000000000000000000000000"
    local opts="-d -aes-${key_bits}-cbc -nosalt -K $key_hex -iv $iv"
    [[ "$nopad" == "nopad" ]] && opts+=" -nopad"
    echo -n "$data_hex" | xxd -r -p | openssl enc $opts 2>/dev/null | xxd -p | tr -d '\n'
}

_aes_encrypt() {
    local key_hex="$1" data_hex="$2" nopad="${3:-}"
    local key_bits=$(( ${#key_hex} * 4 ))
    local iv="00000000000000000000000000000000"
    local opts="-aes-${key_bits}-cbc -nosalt -K $key_hex -iv $iv"
    [[ "$nopad" == "nopad" ]] && opts+=" -nopad"
    echo -n "$data_hex" | xxd -r -p | openssl enc $opts 2>/dev/null | xxd -p | tr -d '\n'
}

_des_ecb_encrypt() {
    local key_hex="$1" data_hex="$2" result
    result=$(echo -n "$data_hex" | xxd -r -p | openssl enc -des-ecb -nosalt -nopad -K "$key_hex" -provider legacy -provider default 2>/dev/null | xxd -p | tr -d '\n')
    if [[ -z "$result" ]]; then
        result=$(echo -n "$data_hex" | xxd -r -p | openssl enc -des-ecb -nosalt -nopad -K "$key_hex" 2>/dev/null | xxd -p | tr -d '\n')
    fi
    echo -n "$result"
}

_des_cbc_mac() {
    local key_hex="$1" data_hex="$2"
    local block="0000000000000000"
    local data_len=$(( ${#data_hex} / 2 ))
    local pos=0
    while (( pos < ${#data_hex} )); do
        local chunk="${data_hex:$pos:16}"
        block=$(hex_xor "$block" "$chunk")
        block=$(_des_ecb_encrypt "$key_hex" "$block")
        [[ -z "$block" ]] && return 1
        block="${block:0:16}"
        pos=$((pos + 16))
    done
    echo "$block"
}

_oracle7_hash() {
    local user="$1" pass="$2"
    local combined
    combined=$(toupper_str "${user}${pass}")
    # Convert to UCS-2 BE
    local ucs2=""
    for (( i=0; i<${#combined}; i++ )); do
        local ch="${combined:i:1}"
        ucs2+="00"
        ucs2+=$(printf '%02x' "'$ch")
    done
    # Pad to multiple of 16 hex chars (8 bytes)
    local ucs2_len=${#ucs2}
    local padded_len=$(( ((ucs2_len + 15) / 16) * 16 ))
    if (( padded_len == 0 )); then padded_len=16; fi
    while (( ${#ucs2} < padded_len )); do ucs2+="00"; done

    local intermediate
    intermediate=$(_des_cbc_mac "0123456789abcdef" "$ucs2") || return 1
    local final_hash
    final_hash=$(_des_cbc_mac "$intermediate" "$ucs2") || return 1
    echo "${final_hash}0000000000000000"
}

_compute_password_hash() {
    local vtype=$1 user="$2" pass="$3" vfr_hex="$4"
    case $vtype in
        $VTYPE_ORCL7)
            _oracle7_hash "$user" "$pass"
            ;;
        $VTYPE_MD5|$VTYPE_SMD5)
            local pass_hex
            pass_hex=$(str_to_hex "$pass")
            _md5 "$pass_hex"
            ;;
        $VTYPE_SSH1|$VTYPE_SH1)
            local pass_hex
            pass_hex=$(str_to_hex "$pass")
            local data="$pass_hex"
            if (( vtype == VTYPE_SSH1 )) && [[ -n "$vfr_hex" ]]; then
                local vfr_bin
                vfr_bin=$(hex_to_str "$vfr_hex" | xxd -p | tr -d '\n')
                data+="$vfr_bin"
            fi
            local sha
            sha=$(_sha1 "$data")
            # Pad to 24 bytes (48 hex chars)
            while (( ${#sha} < 48 )); do sha+="00"; done
            echo "${sha:0:48}"
            ;;
        $VTYPE_SHA512)
            local pass_hex
            pass_hex=$(str_to_hex "$pass")
            local data="$pass_hex"
            if [[ -n "$vfr_hex" ]]; then
                local vfr_bin
                vfr_bin=$(hex_to_str "$vfr_hex" | xxd -p | tr -d '\n')
                data+="$vfr_bin"
            fi
            local sha
            sha=$(_sha512 "$data")
            echo "${sha:0:64}"
            ;;
        *)
            local pass_hex
            pass_hex=$(str_to_hex "$pass")
            _sha1 "$pass_hex"
            ;;
    esac
}

_pbkdf2() {
    local pass_ascii="$1" salt_hex="$2" dk_len=$3
    local result
    # Try openssl kdf (OpenSSL 3.x)
    result=$(openssl kdf -keylen "$dk_len" -kdfopt digest:SHA1 -kdfopt iter:4096 \
        -kdfopt "pass:$pass_ascii" -kdfopt "hexsalt:$salt_hex" PBKDF2 2>/dev/null \
        | tr -d ':' | tr 'A-F' 'a-f')
    if [[ -n "$result" ]]; then echo "$result"; return 0; fi
    # Fallback: perl with core Digest::SHA module
    perl -MDigest::SHA=hmac_sha1 -e '
        my ($p,$sh,$dl)=@ARGV; my $s=pack("H*",$sh); my $dk="";
        my $nb=int(($dl+19)/20);
        for my $i(1..$nb){my $u=hmac_sha1($s.pack("N",$i),$p);my $t=$u;
        for(2..4096){$u=hmac_sha1($u,$p);$t^=$u}$dk.=$t}
        print unpack("H*",substr($dk,0,$dl)),"\n";
    ' "$pass_ascii" "$salt_hex" "$dk_len" 2>/dev/null
}

_derive_session_key() {
    local vtype=$1 srv_hex="$2" cli_hex="$3"
    local sk_len
    case $vtype in
        $VTYPE_ORCL7|$VTYPE_MD5|$VTYPE_SMD5) sk_len=16 ;;
        $VTYPE_SSH1|$VTYPE_SH1) sk_len=24 ;;
        $VTYPE_SHA512) sk_len=32 ;;
        *) sk_len=16 ;;
    esac
    # XOR server[16..16+sk_len] with client[16..16+sk_len]
    local srv_part="${srv_hex:32:$((sk_len*2))}"
    local cli_part="${cli_hex:32:$((sk_len*2))}"
    local xored
    xored=$(hex_xor "$srv_part" "$cli_part")

    local session_key=""
    case $vtype in
        $VTYPE_ORCL7|$VTYPE_MD5|$VTYPE_SMD5)
            session_key=$(_md5 "$xored")
            session_key="${session_key:0:32}"
            ;;
        $VTYPE_SSH1|$VTYPE_SH1)
            local part1
            part1=$(_md5 "${xored:0:32}")
            local part2
            part2=$(_md5 "${xored:32:16}")
            session_key="${part1:0:32}${part2:0:16}"
            ;;
        $VTYPE_SHA512)
            local part1
            part1=$(_md5 "${xored:0:32}")
            local part2
            part2=$(_md5 "${xored:32:32}")
            session_key="${part1:0:32}${part2:0:32}"
            ;;
    esac
    echo "$session_key"
}

# Read auth RPA response, extract AUTH_SESSKEY and AUTH_VFR_DATA
_AUTH_SESSKEY_HEX=""
_AUTH_VFR_HEX=""
_AUTH_VTYPE=0

_read_auth_rpa() {
    unmarshal_ub2 || return 1
    local nb_pairs=$R
    for (( i=0; i<nb_pairs; i++ )); do
        unmarshal_sb4 || return 1; local kl=$R
        local key_hex=""
        if (( kl > 0 )); then
            unmarshal_clr || return 1; key_hex="$R"
        fi
        unmarshal_sb4 || return 1; local vl=$R
        local val_hex=""
        if (( vl > 0 )); then
            unmarshal_clr || return 1; val_hex="$R"
        fi
        unmarshal_sb4 || return 1; local flag=$R

        local key_str
        key_str=$(hex_to_str "$key_hex")
        if [[ "$key_str" == "AUTH_SESSKEY" ]]; then
            _AUTH_SESSKEY_HEX="$val_hex"
        elif [[ "$key_str" == "AUTH_VFR_DATA" ]]; then
            _AUTH_VFR_HEX="$val_hex"
            _AUTH_VTYPE=$flag
        fi
    done
}

_skip_rpa_generic() {
    unmarshal_ub2 || return 1; local np=$R
    for (( i=0; i<np; i++ )); do
        unmarshal_sb4 || return 1; local kl=$R
        if (( kl > 0 )); then unmarshal_clr || return 1; fi
        unmarshal_sb4 || return 1; local vl=$R
        if (( vl > 0 )); then unmarshal_clr || return 1; fi
        unmarshal_sb4 || return 1
    done
}

_read_auth_oer() {
    if (( TTC_VERSION >= 3 )); then unmarshal_ub2 || return 1; fi
    unmarshal_ub4 || return 1  # curRow
    unmarshal_ub2 || return 1; local retcode=$R
    unmarshal_ub2 || return 1  # arrayElemWError
    unmarshal_ub2 || return 1  # arrayElemErrno
    unmarshal_ub2 || return 1  # currCursorID
    unmarshal_sb2 || return 1  # errorPosition
    unmarshal_ub1 || return 1  # sqlType
    unmarshal_ub1 || return 1  # oerFatal
    unmarshal_ub1 || return 1  # flags
    unmarshal_ub1 || return 1  # userCursorOpt
    unmarshal_ub1 || return 1  # upiParam
    unmarshal_ub1 || return 1  # warningFlag
    unmarshal_ub4 || return 1  # rba
    unmarshal_ub2 || return 1  # partitionId
    unmarshal_ub1 || return 1  # tableId
    unmarshal_ub4 || return 1  # blockNumber
    unmarshal_ub2 || return 1  # slotNumber
    unmarshal_sb4 || return 1  # osError
    unmarshal_ub1 || return 1  # stmtNumber
    unmarshal_ub1 || return 1  # callNumber
    unmarshal_ub2 || return 1  # pad1
    unmarshal_ub4 || return 1  # successIters
    unmarshal_dalc || return 1 # DALC
    unmarshal_ub2 || return 1; local n4=$R
    for (( i=0; i<n4; i++ )); do unmarshal_ub2 || return 1; done
    unmarshal_ub4 || return 1; local n3=$R
    for (( i=0; i<n3; i++ )); do unmarshal_ub4 || return 1; done
    unmarshal_ub2 || return 1 # trailing
    if (( retcode != 0 )); then
        unmarshal_clr || return 1
        ORA_ERRMSG="ORA-$(printf '%05d' $retcode): $(hex_to_str "$R")"
    fi
    ORA_ERROR=$retcode
    return $retcode
}

_skip_piggyback() {
    tns_read_byte || return 1
    local sub=$R
    case $sub in
        4)
            unmarshal_ub2; unmarshal_ub1
            unmarshal_ub2 || return 1; local kv=$R
            if (( kv > 0 )); then
                unmarshal_ub1
                for (( i=0; i<kv; i++ )); do
                    unmarshal_ub2 || return 1
                    if (( R > 0 )); then unmarshal_clr; fi
                    unmarshal_ub2 || return 1
                    if (( R > 0 )); then unmarshal_clr; fi
                    unmarshal_ub2
                done
            fi
            unmarshal_ub4; unmarshal_ub4; unmarshal_ub2
            ;;
        5)
            unmarshal_ub2; unmarshal_ub1
            unmarshal_ub4 || return 1; local kv=$R
            unmarshal_ub1
            for (( i=0; i<kv; i++ )); do
                unmarshal_ub2 || return 1
                if (( R > 0 )); then unmarshal_clr; fi
                unmarshal_ub2 || return 1
                if (( R > 0 )); then unmarshal_clr; fi
                unmarshal_ub2
            done
            unmarshal_ub4
            ;;
        2)
            unmarshal_ub2 || return 1; local nb=$R
            unmarshal_ub1
            if (( nb > 0 )); then unmarshal_skip_bytes $nb; fi
            ;;
        7)
            unmarshal_dalc
            ;;
    esac
}

_read_rpc_response() {
    local is_sesskey=${1:-0}
    while true; do
        tns_read_byte || return 1
        local code=$R
        case $code in
            8) # RPA
                if (( is_sesskey )); then
                    _read_auth_rpa || return 1
                else
                    _skip_rpa_generic || return 1
                fi
                ;;
            4) # OER
                process_eocs || return 1
                _read_auth_oer
                return $?
                ;;
            9) # EOCS
                process_eocs || return 1
                return 0
                ;;
            15) # Warning
                unmarshal_ub2; unmarshal_ub2; unmarshal_ub2
                ;;
            23) # Piggyback
                _skip_piggyback || return 1
                ;;
            *) return 1 ;;
        esac
    done
}

auth_login() {
    local user="$1" pass="$2"
    local upper_user
    upper_user=$(toupper_str "$user")
    local ulen=${#upper_user}

    # Step 1: Protocol negotiation
    tti_proto_negotiate || { die "Protocol negotiation failed"; return 1; }

    # Step 2: Data type negotiation
    tti_dty_negotiate || { die "Data type negotiation failed"; return 1; }

    # Enable compressed encoding
    COMPRESSED=1

    local hostname
    hostname=$(hostname 2>/dev/null || echo "unknown")
    local pid_str="$$"
    local sysuser="${USER:-unknown}"

    # Step 3: OSESSKEY (func 118)
    marshal_ub1 $TTI_FUN
    marshal_ub1 $TTI_FUNC_OSESSKEY
    marshal_ub1 1  # seq

    marshal_ptr
    marshal_sb4 $ulen
    marshal_ub4 1  # logonMode
    marshal_ptr
    marshal_ub4 5  # 5 KV pairs
    marshal_ptr
    marshal_ptr

    local user_hex
    user_hex=$(str_to_hex "$upper_user")
    marshal_bytes "$user_hex"

    marshal_kv_str "AUTH_TERMINAL" "$hostname"
    marshal_kv_str "AUTH_PROGRAM_NM" "OraC"
    marshal_kv_str "AUTH_MACHINE" "$hostname"
    marshal_kv_str "AUTH_PID" "$pid_str"
    marshal_kv_str "AUTH_SID" "$sysuser"
    tns_flush

    # Step 4: Read OSESSKEY response
    _AUTH_SESSKEY_HEX="" _AUTH_VFR_HEX="" _AUTH_VTYPE=0
    _read_rpc_response 1
    local osess_rc=$?
    if (( osess_rc != 0 )); then
        die "OSESSKEY failed: $ORA_ERRMSG"
        return 1
    fi

    [[ -z "$_AUTH_SESSKEY_HEX" ]] && { die "No AUTH_SESSKEY"; return 1; }

    local vtype=$_AUTH_VTYPE
    if (( vtype == 0 )); then vtype=$VTYPE_ORCL7; fi

    # Decode server session key (the value is hex text, decode to binary hex)
    local sesskey_text
    sesskey_text=$(hex_to_str "$_AUTH_SESSKEY_HEX")
    sesskey_text=$(toupper_str "$sesskey_text")
    local sesskey_bin_hex
    sesskey_bin_hex=$(echo -n "$sesskey_text" | tr '[:upper:]' '[:lower:]')
    local sesskey_bin_len=$(( ${#sesskey_bin_hex} / 2 ))

    # Decode salt
    local salt_hex=""
    if [[ -n "$_AUTH_VFR_HEX" ]]; then
        local vfr_text
        vfr_text=$(hex_to_str "$_AUTH_VFR_HEX")
        salt_hex=$(echo -n "$vfr_text" | tr '[:upper:]' '[:lower:]')
    fi
    local salt_bin_len=$(( ${#salt_hex} / 2 ))

    # Step 5: Compute password hash
    local pwd_hash
    pwd_hash=$(_compute_password_hash $vtype "$upper_user" "$pass" "$_AUTH_VFR_HEX")
    [[ -z "$pwd_hash" ]] && { die "Password hash failed"; return 1; }
    local pwd_hash_len=$(( ${#pwd_hash} / 2 ))

    # PBKDF2 if salt available
    if (( salt_bin_len > 0 )); then
        local dk_len
        case $vtype in
            $VTYPE_SHA512) dk_len=32 ;;
            $VTYPE_SH1|$VTYPE_SSH1) dk_len=24 ;;
            *) dk_len=16 ;;
        esac
        local pwd_ascii
        pwd_ascii=$(toupper_str "$pwd_hash")
        local derived
        derived=$(_pbkdf2 "$pwd_ascii" "$salt_hex" $dk_len)
        [[ -n "$derived" ]] && { pwd_hash="$derived"; pwd_hash_len=$dk_len; }
    fi

    # Determine AES key length
    local aes_key_len=$pwd_hash_len
    if (( aes_key_len != 16 && aes_key_len != 24 && aes_key_len != 32 )); then
        aes_key_len=16
    fi
    local aes_key="${pwd_hash:0:$((aes_key_len*2))}"

    # Decrypt server session key
    local decrypted_srv
    decrypted_srv=$(_aes_decrypt "$aes_key" "$sesskey_bin_hex" "nopad")

    # Generate client random
    local cr_len=$sesskey_bin_len
    if (( cr_len > 64 )); then cr_len=64; fi
    local client_random
    client_random=$(_random_hex $cr_len)

    # Encrypt client random
    local encrypted_client
    encrypted_client=$(_aes_encrypt "$aes_key" "$client_random" "nopad")

    # Derive session key
    local session_key
    session_key=$(_derive_session_key $vtype "$decrypted_srv" "$client_random")

    # Build encrypted password token
    local random_prefix
    random_prefix=$(_random_hex 16)
    local pass_hex
    pass_hex=$(str_to_hex "$pass")
    local pwd_plaintext="${random_prefix}${pass_hex}"

    local sk_len=$(( ${#session_key} / 2 ))
    if (( sk_len != 16 && sk_len != 24 && sk_len != 32 )); then sk_len=16; fi
    local sk_key="${session_key:0:$((sk_len*2))}"

    local enc_password
    enc_password=$(_aes_encrypt "$sk_key" "$pwd_plaintext")

    # Hex-encode for transmission (uppercase ASCII hex)
    local enc_pw_text
    enc_pw_text=$(toupper_str "$enc_password")
    local enc_pw_hex
    enc_pw_hex=$(str_to_hex "$enc_pw_text")

    local enc_ck_text
    enc_ck_text=$(toupper_str "$encrypted_client")
    local enc_ck_hex
    enc_ck_hex=$(str_to_hex "$enc_ck_text")

    # Step 6: OAUTH (func 115)
    marshal_ub1 $TTI_FUN
    marshal_ub1 $TTI_FUNC_OAUTH
    marshal_ub1 2  # seq

    marshal_ptr
    marshal_sb4 $ulen
    marshal_ub4 $((1 | 0x100))  # logonMode = KPZ_LOGON | KPZ_NEWPASSWD
    marshal_ptr
    marshal_ub4 13  # 13 KV pairs
    marshal_ptr
    marshal_ptr

    marshal_bytes "$user_hex"

    marshal_kv_str "AUTH_PASSWORD" "$enc_pw_text"
    marshal_kv_str "AUTH_TERMINAL" "$hostname"
    marshal_kv "AUTH_SESSKEY" "$enc_ck_hex" 1
    marshal_kv_str "AUTH_PROGRAM_NM" "OraC"
    marshal_kv_str "AUTH_MACHINE" "$hostname"
    marshal_kv_str "AUTH_PID" "$pid_str"
    marshal_kv_str "AUTH_ACL" "4400"
    marshal_kv "AUTH_ALTER_SESSION" "$(str_to_hex "ALTER SESSION SET TIME_ZONE='UTC'")" 1
    marshal_kv_str "SESSION_CLIENT_LOBATTR" "1"
    marshal_kv_str "SESSION_CLIENT_DRIVER_NAME" "orac"
    marshal_kv_str "SESSION_CLIENT_VERSION" "202375424"
    marshal_kv_str "AUTH_CONNECT_STRING" ""
    marshal_kv_str "AUTH_COPYRIGHT" "\"Oracle
Everybody follows
Speedy bits exchange
Stars await to glow\"
The preceding key is copyrighted by Oracle Corporation.
Duplication of this key is not allowed without permission
from Oracle Corporation. Copyright 2003 Oracle Corporation."

    tns_flush

    # Step 7: Read OAUTH response
    ORA_ERROR=0 ORA_ERRMSG=""
    _read_rpc_response 0
    local rc=$?
    if (( rc != 0 )); then
        die "Authentication failed: $ORA_ERRMSG"
        return 1
    fi

    SEQ_NUM=2
    CONNECTED=1
    return 0
}

# =====================================================================
#  SQL EXECUTION
# =====================================================================
detect_sql_kind() {
    local sql="$1"
    local first_word
    first_word=$(echo "$sql" | sed 's/^[[:space:]]*//' | cut -d' ' -f1 | tr '[:lower:]' '[:upper:]')
    case "$first_word" in
        SELECT) echo $SQL_SELECT ;;
        INSERT) echo $SQL_INSERT ;;
        UPDATE) echo $SQL_UPDATE ;;
        DELETE) echo $SQL_DELETE ;;
        BEGIN|DECLARE) echo $SQL_PLSQL ;;
        ALTER) echo $SQL_ALTER_SESSION ;;
        CALL) echo $SQL_CALL ;;
        *) echo $SQL_OTHER ;;
    esac
}

CURRENT_SQL_KIND=0

tti_execute() {
    local sql="$1" sql_kind=$2 fetch_rows=${3:-100}
    local sql_len=${#sql}
    local sql_hex
    sql_hex=$(str_to_hex "$sql")

    local is_plsql=0 is_query=0
    if (( sql_kind == SQL_PLSQL || sql_kind == SQL_CALL )); then is_plsql=1; fi
    if (( sql_kind == SQL_SELECT )); then is_query=1; fi

    local options=$((OALL_NPL | OALL_PARSE | OALL_EXECUTE))

    # al8i4 array (13 elements)
    local -a al8i4=(1 0 0 0 0 0 0 0 0 0 0 0 0)
    if (( is_plsql || sql_kind == SQL_OTHER || sql_kind == SQL_ALTER_SESSION )); then
        al8i4[1]=1
    elif (( !is_query )); then
        al8i4[1]=1
    fi
    if (( is_query )); then al8i4[7]=1; fi
    if (( sql_kind == SQL_INSERT || sql_kind == SQL_UPDATE || sql_kind == SQL_DELETE )); then
        al8i4[9]=$((al8i4[9] | 0x4000))
    fi
    al8i4[9]=$((al8i4[9] | 0x8000))

    CURRENT_SQL_KIND=$sql_kind

    # Reset result state
    COL_NAMES=() COL_TYPES=() COL_WIDTHS=() NCOLS=0
    ROW_DATA=() NROWS=0 FETCH_COMPLETE=0 ROWS_AFFECTED=0
    BVC_FOUND=0 BVC_BITS=() PREV_ROW=()
    ORA_ERROR=0 ORA_ERRMSG=""

    # TTI function header
    SEQ_NUM=$((SEQ_NUM + 1))
    marshal_ub1 $TTI_FUN
    marshal_ub1 $TTI_FUNC_OALL8
    marshal_ub1 $((SEQ_NUM & 0xFF))

    # PISDEF
    marshal_ub4 $options
    marshal_sword $CURSOR_ID

    if (( sql_len > 0 )); then marshal_ptr; else marshal_nullptr; fi
    marshal_sword $sql_len

    marshal_ptr
    marshal_sword 13

    marshal_nullptr; marshal_nullptr

    if (( is_query )); then
        marshal_ub4 $((0xFFFFFFFF))
        marshal_ub4 $fetch_rows
    else
        marshal_ub4 0; marshal_ub4 0
    fi

    if (( is_plsql )); then
        marshal_ub4 32760
    else
        marshal_ub4 $((0x7FFFFFFF))
    fi

    marshal_nullptr; marshal_sword 0

    for (( i=0; i<5; i++ )); do marshal_nullptr; done
    marshal_nullptr; marshal_sword 0

    marshal_ub4 0; marshal_nullptr; marshal_ptr

    marshal_nullptr; marshal_ub4 0; marshal_nullptr; marshal_ub4 0; marshal_ub4 0

    if (( sql_kind == SQL_INSERT || sql_kind == SQL_UPDATE || sql_kind == SQL_DELETE )); then
        marshal_ptr; marshal_ub4 0; marshal_ptr
    else
        marshal_nullptr; marshal_ub4 0; marshal_nullptr
    fi

    if (( sql_len > 0 )); then marshal_bytes "$sql_hex"; fi

    for (( i=0; i<13; i++ )); do marshal_ub4 ${al8i4[$i]}; done

    tns_flush

    _tti_read_response
}

tti_fetch() {
    local rows_to_fetch=${1:-100}
    SEQ_NUM=$((SEQ_NUM + 1))
    marshal_ub1 $TTI_FUN
    marshal_ub1 $TTI_FUNC_OFETCH
    marshal_ub1 $((SEQ_NUM & 0xFF))
    marshal_sword $CURSOR_ID
    marshal_sword $rows_to_fetch
    tns_flush
    NROWS=0 ROW_DATA=()
    BVC_FOUND=0 BVC_BITS=() PREV_ROW=()
    _tti_read_response
}

tti_commit() {
    SEQ_NUM=$((SEQ_NUM + 1))
    marshal_ub1 $TTI_FUN
    marshal_ub1 $TTI_FUNC_OCOMMIT
    marshal_ub1 $((SEQ_NUM & 0xFF))
    tns_flush
    _tti_simple_rpc
}

tti_rollback() {
    SEQ_NUM=$((SEQ_NUM + 1))
    marshal_ub1 $TTI_FUN
    marshal_ub1 $TTI_FUNC_OROLLBACK
    marshal_ub1 $((SEQ_NUM & 0xFF))
    tns_flush
    _tti_simple_rpc
}

tti_logoff() {
    SEQ_NUM=$((SEQ_NUM + 1))
    marshal_ub1 $TTI_FUN
    marshal_ub1 $TTI_FUNC_OLOGOFF
    marshal_ub1 $((SEQ_NUM & 0xFF))
    tns_flush
    _tti_simple_rpc
}

_tti_simple_rpc() {
    while true; do
        tns_read_byte || return 1
        local code=$R
        case $code in
            $TTI_OER)
                process_eocs
                if (( TTC_VERSION >= 3 )); then unmarshal_ub2; fi
                unmarshal_ub4
                unmarshal_ub2 || return 1
                return 0
                ;;
            $TTI_RPA)
                unmarshal_ub2 || return 1; local nv=$R
                for (( i=0; i<nv; i++ )); do unmarshal_ub4; done
                ;;
            9)  # EOCS
                process_eocs
                if (( TTC_VERSION >= 3 )); then unmarshal_ub2; fi
                return 0
                ;;
            23) _skip_piggyback ;;
            *) ;;
        esac
    done
}

# =====================================================================
#  RESPONSE PARSING
# =====================================================================
_read_dcb() {
    tns_read_byte || return 1; local skip_count=$R
    if (( skip_count > 0 )); then unmarshal_skip_bytes $skip_count; fi
    unmarshal_ub4 || return 1

    unmarshal_ub4 || return 1; NCOLS=$R
    if (( NCOLS <= 0 )); then return 0; fi
    if (( NCOLS > 0 )); then unmarshal_ub1 || return 1; fi

    COL_NAMES=() COL_TYPES=() COL_WIDTHS=()
    for (( c=0; c<NCOLS; c++ )); do
        unmarshal_ub1 || return 1; COL_TYPES[$c]=$R
        unmarshal_ub1 || return 1   # flags
        unmarshal_ub1 || return 1   # precision
        unmarshal_sb2 || return 1   # scale
        unmarshal_sb4 || return 1; local max_len=$R
        COL_WIDTHS[$c]=$max_len
        unmarshal_sb4 || return 1   # oacmal
        unmarshal_sb4 || return 1   # oacfl2
        unmarshal_dalc || return 1  # toid
        unmarshal_ub2 || return 1   # oacvsn
        unmarshal_ub2 || return 1   # charset
        unmarshal_ub1 || return 1   # oaccsfrm
        if (( TTC_VERSION >= 2 )); then unmarshal_ub4 || return 1; fi
        unmarshal_ub1 || return 1   # nullable
        unmarshal_ub1 || return 1   # udscnl
        unmarshal_dalc || return 1  # column name
        local name_hex="$R"
        COL_NAMES[$c]=$(hex_to_str "$name_hex")
        unmarshal_dalc || return 1  # schema name
        unmarshal_dalc || return 1  # table name
        if (( TTC_VERSION >= 3 )); then
            unmarshal_ub2 || return 1
            if (( TTC_VERSION >= 6 )); then unmarshal_ub4 || return 1; fi
        fi
    done

    unmarshal_dalc || return 1
    if (( TTC_VERSION >= 3 )); then
        unmarshal_ub4; unmarshal_ub4
        if (( TTC_VERSION >= 4 )); then
            unmarshal_ub4; unmarshal_ub4
            if (( TTC_VERSION >= 5 )); then unmarshal_dalc || return 1; fi
        fi
    fi
}

_read_rxh() {
    unmarshal_ub1 || return 1   # flags
    unmarshal_ub2 || return 1   # num_reqs
    unmarshal_ub2 || return 1   # iter_num
    unmarshal_ub2 || return 1   # num_iters
    unmarshal_ub2 || return 1   # uac_buf_len
    unmarshal_dalc || return 1  # bit vector
    unmarshal_dalc || return 1  # second DALC
}

_read_bvc() {
    unmarshal_ub2 || return 1
    local nbytes=$(( (NCOLS + 7) / 8 ))
    BVC_BITS=()
    for (( i=0; i<nbytes; i++ )); do
        unmarshal_ub1 || return 1
        BVC_BITS[$i]=$R
    done
    BVC_FOUND=1
}

_read_rxd() {
    if (( NCOLS <= 0 )); then return 0; fi
    local row_start=$((NROWS * NCOLS))
    for (( c=0; c<NCOLS; c++ )); do
        local col_sent=1
        if (( BVC_FOUND )); then
            local byte_idx=$((c / 8))
            local bit_idx=$((c % 8))
            col_sent=$(( (${BVC_BITS[$byte_idx]:-0} >> bit_idx) & 1 ))
        fi
        if (( col_sent )); then
            unmarshal_clr || return 1
            ROW_DATA[$((row_start + c))]="$R"
        else
            ROW_DATA[$((row_start + c))]="${PREV_ROW[$c]:-}"
        fi
    done
    # Save current row as prev for BVC
    for (( c=0; c<NCOLS; c++ )); do
        PREV_ROW[$c]="${ROW_DATA[$((row_start + c))]}"
    done
    NROWS=$((NROWS + 1))
    BVC_FOUND=0
}

_read_rpa() {
    unmarshal_ub2 || return 1; local nvals=$R
    local cursor_val=0
    for (( i=0; i<nvals; i++ )); do
        unmarshal_ub4 || return 1
        if (( i == 2 && R > 0 )); then cursor_val=$R; fi
    done
    if (( cursor_val > 0 )); then CURSOR_ID=$cursor_val; fi

    unmarshal_ub2 || return 1; local hash_len=$R
    if (( hash_len > 0 )); then unmarshal_skip_bytes $hash_len; fi

    unmarshal_ub2 || return 1; local nkv=$R
    for (( i=0; i<nkv; i++ )); do
        unmarshal_ub2 || return 1
        if (( R > 0 )); then unmarshal_clr || return 1; fi
        unmarshal_ub2 || return 1
        if (( R > 0 )); then unmarshal_clr || return 1; fi
        unmarshal_ub2 || return 1
    done

    if (( TTC_VERSION >= 4 )); then
        unmarshal_ub4 || return 1; local nbytes=$R
        if (( nbytes > 0 )); then unmarshal_skip_bytes $nbytes; fi
    fi

    if (( CURRENT_SQL_KIND == SQL_INSERT || CURRENT_SQL_KIND == SQL_UPDATE || CURRENT_SQL_KIND == SQL_DELETE )); then
        unmarshal_ub4 || return 1; local n=$R
        for (( i=0; i<n; i++ )); do unmarshal_sb8 || return 1; done
    fi
}

_read_oer() {
    if (( TTC_VERSION >= 3 )); then unmarshal_ub2 || return 1; fi

    unmarshal_ub4 || return 1; local cur_row=$R
    unmarshal_ub2 || return 1; local retcode=$R
    unmarshal_ub2 || return 1  # arrayElemWError
    unmarshal_ub2 || return 1  # arrayElemErrno
    unmarshal_ub2 || return 1; local cursor_id=$R
    unmarshal_sb2 || return 1  # errorPosition
    unmarshal_ub1 || return 1  # sqlType
    unmarshal_sb2 || return 1  # oerFatal
    unmarshal_sb2 || return 1  # flags
    unmarshal_sb2 || return 1  # userCursorOpt
    unmarshal_ub1 || return 1  # upiParam
    unmarshal_ub1 || return 1  # warningFlag
    unmarshal_ub4 || return 1  # rba
    unmarshal_ub2 || return 1  # partitionId
    unmarshal_ub1 || return 1  # tableId
    unmarshal_ub4 || return 1  # blockNumber
    unmarshal_ub2 || return 1  # slotNumber
    unmarshal_sb4 || return 1  # osError
    unmarshal_ub1 || return 1  # stmtNumber
    unmarshal_ub1 || return 1  # callNumber
    unmarshal_ub2 || return 1  # pad1
    unmarshal_ub4 || return 1; local success_iters=$R
    unmarshal_dalc || return 1

    unmarshal_ub2 || return 1; local n4=$R
    for (( i=0; i<n4; i++ )); do unmarshal_ub2 || return 1; done
    unmarshal_ub4 || return 1; local n3=$R
    for (( i=0; i<n3; i++ )); do unmarshal_ub4 || return 1; done
    unmarshal_ub2 || return 1

    ORA_ERROR=$retcode
    if (( cursor_id > 0 )); then CURSOR_ID=$cursor_id; fi
    if (( cur_row > 0 )); then ROWS_AFFECTED=$cur_row; fi
    if (( success_iters > 0 && ROWS_AFFECTED == 0 )); then ROWS_AFFECTED=$success_iters; fi

    if (( retcode == 1403 )); then
        FETCH_COMPLETE=1
        return 0
    fi
    if (( retcode != 0 )); then
        unmarshal_clr || return 1
        ORA_ERRMSG="ORA-$(printf '%05d' $retcode): $(hex_to_str "$R")"
        return 1
    fi
    return 0
}

_tti_read_response() {
    ORA_ERROR=0 ORA_ERRMSG=""
    while true; do
        tns_read_byte || return 1
        local code=$R
        case $code in
            $TTI_DCB)  _read_dcb || return 1 ;;
            $TTI_RXH)  _read_rxh || return 1 ;;
            $TTI_RXD)  _read_rxd || return 1 ;;
            $TTI_RPA)  _read_rpa || return 1 ;;
            $TTI_BVC)  _read_bvc || return 1 ;;
            $TTI_OER)
                process_eocs || return 1
                _read_oer
                return $?
                ;;
            9)  # EOCS (stale, consume and continue)
                process_eocs || return 1
                if (( TTC_VERSION >= 3 )); then unmarshal_ub2 || return 1; fi
                ;;
            15) # Warning
                unmarshal_ub2; unmarshal_ub2; unmarshal_ub2
                ;;
            23) _skip_piggyback || return 1 ;;
            11) ;; # IOV
            *) ;;
        esac
    done
}

# =====================================================================
#  DATA TYPE DECODING
# =====================================================================
decode_oracle_number() {
    local hex="$1"
    local len=$(( ${#hex} / 2 ))
    if (( len == 0 )); then echo ""; return; fi

    local b0=$((16#${hex:0:2}))
    if (( len == 1 && b0 == 0x80 )); then echo "0"; return; fi

    local negative=0
    if (( (b0 & 0x80) == 0 )); then negative=1; fi

    local exponent result=0
    if (( negative )); then
        exponent=$((62 - (b0 & 0x7F)))
        local end=$len
        local last_byte=$((16#${hex:$((len*2-2)):2}))
        if (( last_byte == 0x66 )); then end=$((end - 1)); fi
        for (( i=1; i<end; i++ )); do
            local d=$((101 - 16#${hex:$((i*2)):2}))
            result=$((result * 100 + d))
        done
        local pairs=$((end - 1))
        local shift=$((exponent - pairs + 1))
        for (( i=0; i<shift; i++ )); do result=$((result * 100)); done
        echo "-${result}"
    else
        exponent=$(( (b0 & 0x7F) - 65 ))
        for (( i=1; i<len; i++ )); do
            local d=$((16#${hex:$((i*2)):2} - 1))
            result=$((result * 100 + d))
        done
        local pairs=$((len - 1))
        local shift=$((exponent - pairs + 1))
        for (( i=0; i<shift; i++ )); do result=$((result * 100)); done
        echo "${result}"
    fi
}

decode_oracle_date() {
    local hex="$1"
    if (( ${#hex} < 14 )); then echo ""; return; fi
    local century=$((16#${hex:0:2} - 100))
    local year=$((16#${hex:2:2} - 100))
    local month=$((16#${hex:4:2}))
    local day=$((16#${hex:6:2}))
    local hour=$((16#${hex:8:2} - 1))
    local minute=$((16#${hex:10:2} - 1))
    local second=$((16#${hex:12:2} - 1))
    printf '%04d-%02d-%02d %02d:%02d:%02d' $((century * 100 + year)) $month $day $hour $minute $second
}

get_cell_value() {
    local row=$1 col=$2
    local idx=$((row * NCOLS + col))
    local hex="${ROW_DATA[$idx]:-}"
    [[ -z "$hex" ]] && { echo ""; return; }
    local col_type=${COL_TYPES[$col]:-1}
    case $col_type in
        2)  # NUMBER
            decode_oracle_number "$hex"
            ;;
        12) # DATE
            decode_oracle_date "$hex"
            ;;
        180|181) # TIMESTAMP
            decode_oracle_date "$hex"
            ;;
        *)  # VARCHAR2, CHAR, etc.
            hex_to_str "$hex"
            ;;
    esac
}

# =====================================================================
#  TABLE FORMATTER
# =====================================================================
format_table() {
    local total_rows=$NROWS
    if (( total_rows == 0 && NCOLS == 0 )); then return; fi

    # Collect all cell values and compute column widths
    local -a widths=()
    local -a all_cells=()
    for (( c=0; c<NCOLS; c++ )); do
        widths[$c]=${#COL_NAMES[$c]}
    done

    for (( r=0; r<total_rows; r++ )); do
        for (( c=0; c<NCOLS; c++ )); do
            local val
            val=$(get_cell_value $r $c)
            all_cells[$((r * NCOLS + c))]="$val"
            local vlen=${#val}
            if (( vlen > ${widths[$c]} )); then widths[$c]=$vlen; fi
        done
    done

    # Cap column widths, enforce minimum
    local pad=$OPT_PADDING
    for (( c=0; c<NCOLS; c++ )); do
        if (( widths[$c] < 4 )); then widths[$c]=4; fi
        local max_w=$((OPT_LINESIZE / NCOLS - 2 * pad - 3))
        if (( max_w < 10 )); then max_w=10; fi
        if (( widths[$c] > max_w )); then widths[$c]=$max_w; fi
    done

    # Build separator line
    local sep="+"
    for (( c=0; c<NCOLS; c++ )); do
        local w=$((widths[$c] + 2 * pad))
        local dashes=""
        for (( d=0; d<w; d++ )); do dashes+="-"; done
        sep+="${dashes}+"
    done

    # Print header
    if (( OPT_HEADING )); then
        echo "$sep"
        local hdr="${OPT_COLSEP}"
        for (( c=0; c<NCOLS; c++ )); do
            local name="${COL_NAMES[$c]}"
            local w=${widths[$c]}
            local padded
            padded=$(printf "%-${w}s" "$name")
            if (( ${#padded} > w )); then padded="${padded:0:$w}"; fi
            local spaces=""
            for (( p=0; p<pad; p++ )); do spaces+=" "; done
            hdr+="${spaces}${padded}${spaces}${OPT_COLSEP}"
        done
        echo "$hdr"
        echo "$sep"
    fi

    # Print rows
    local rows_on_page=0
    for (( r=0; r<total_rows; r++ )); do
        if (( OPT_PAGESIZE > 0 && rows_on_page >= OPT_PAGESIZE && OPT_HEADING )); then
            echo "$sep"
            rows_on_page=0
        fi

        # Word-wrap: determine how many display lines this row needs
        local -a cell_lines=()
        local max_lines=1
        for (( c=0; c<NCOLS; c++ )); do
            local val="${all_cells[$((r * NCOLS + c))]}"
            local w=${widths[$c]}
            local nlines=$(( (${#val} + w - 1) / w ))
            if (( nlines < 1 )); then nlines=1; fi
            cell_lines[$c]=$nlines
            if (( nlines > max_lines )); then max_lines=$nlines; fi
        done

        if (( OPT_WRAP )); then
            for (( ln=0; ln<max_lines; ln++ )); do
                local line="${OPT_COLSEP}"
                for (( c=0; c<NCOLS; c++ )); do
                    local val="${all_cells[$((r * NCOLS + c))]}"
                    local w=${widths[$c]}
                    local chunk="${val:$((ln * w)):$w}"
                    local padded
                    padded=$(printf "%-${w}s" "$chunk")
                    if (( ${#padded} > w )); then padded="${padded:0:$w}"; fi
                    local spaces=""
                    for (( p=0; p<pad; p++ )); do spaces+=" "; done
                    line+="${spaces}${padded}${spaces}${OPT_COLSEP}"
                done
                echo "$line"
            done
        else
            local line="${OPT_COLSEP}"
            for (( c=0; c<NCOLS; c++ )); do
                local val="${all_cells[$((r * NCOLS + c))]}"
                local w=${widths[$c]}
                local truncated="${val:0:$w}"
                local padded
                padded=$(printf "%-${w}s" "$truncated")
                if (( ${#padded} > w )); then padded="${padded:0:$w}"; fi
                local spaces=""
                for (( p=0; p<pad; p++ )); do spaces+=" "; done
                line+="${spaces}${padded}${spaces}${OPT_COLSEP}"
            done
            echo "$line"
        fi
        rows_on_page=$((rows_on_page + 1))
    done

    echo "$sep"

    if (( OPT_FEEDBACK )); then
        if (( total_rows == 1 )); then
            echo ""
            echo "1 row selected."
        elif (( total_rows > 0 )); then
            echo ""
            echo "${total_rows} rows selected."
        fi
    fi
}

# =====================================================================
#  COMMAND HANDLERS
# =====================================================================
do_connect() {
    local connstr="$1"
    local user pass host port sid_or_svc use_sid=1

    # Parse user/pass@...
    if [[ "$connstr" == *"@"* ]]; then
        local userpass="${connstr%%@*}"
        local target="${connstr#*@}"
        user="${userpass%%/*}"
        pass="${userpass#*/}"

        if [[ "$target" == "("* ]]; then
            # Full TNS descriptor - extract host, port, sid/service from it
            host=$(echo "$target" | grep -oi 'HOST=[^)]*' | head -1 | cut -d= -f2)
            port=$(echo "$target" | grep -oi 'PORT=[^)]*' | head -1 | cut -d= -f2)
            sid_or_svc=$(echo "$target" | grep -oi 'SID=[^)]*' | head -1 | cut -d= -f2)
            if [[ -z "$sid_or_svc" ]]; then
                sid_or_svc=$(echo "$target" | grep -oi 'SERVICE_NAME=[^)]*' | head -1 | cut -d= -f2)
                use_sid=0
            fi
        elif [[ "$target" == *":"*":"* ]]; then
            # host:port:SID
            host="${target%%:*}"
            local rest="${target#*:}"
            port="${rest%%:*}"
            sid_or_svc="${rest#*:}"
            use_sid=1
        elif [[ "$target" == *":"*"/"* ]]; then
            # host:port/service_name
            host="${target%%:*}"
            local rest="${target#*:}"
            port="${rest%%/*}"
            sid_or_svc="${rest#*/}"
            use_sid=0
        else
            die "Cannot parse connection string: $target"
            return 1
        fi
    else
        die "Invalid connection string"
        return 1
    fi

    [[ -z "$host" || -z "$port" || -z "$sid_or_svc" ]] && {
        die "Missing host, port, or SID/service name"
        return 1
    }

    CONN_HOST="$host" CONN_PORT=$port CONN_SID="$sid_or_svc"
    CONN_USER="$user" CONN_PASS="$pass" USE_SID=$use_sid

    echo "Connecting to ${host}:${port} ..."

    if (( CONNECTED )); then
        sock_close
        CONNECTED=0
    fi

    LARGE_SDU=0 SDU=8192 TDU=2097152
    COMPRESSED=0 TTC_VERSION=0 SEQ_NUM=0 CURSOR_ID=0
    SEND_BUF="" RECV_BUF="" RECV_POS=0

    tns_connect "$host" "$port" "$sid_or_svc" $use_sid || return 1
    auth_login "$user" "$pass" || { sock_close; return 1; }

    echo "Connected to ${sid_or_svc} as ${user}."
}

do_disconnect() {
    if (( CONNECTED )); then
        tti_logoff 2>/dev/null
        sock_close
        CONNECTED=0
        echo "Disconnected."
    fi
}

handle_set() {
    local args="$1"
    local param val
    param=$(echo "$args" | awk '{print toupper($1)}')
    val=$(echo "$args" | awk '{print $2}')

    case "$param" in
        LINESIZE|LIN*)  OPT_LINESIZE=$val ;;
        PAGESIZE|PAG*)  OPT_PAGESIZE=$val ;;
        COLSEP)         OPT_COLSEP=$(echo "$val" | tr -d "'\"") ;;
        PADDING|PAD*)   OPT_PADDING=$val ;;
        HEADING|HEA*)
            [[ "$(echo "$val" | tr '[:lower:]' '[:upper:]')" == "ON" ]] && OPT_HEADING=1 || OPT_HEADING=0
            ;;
        FEEDBACK|FEED*)
            [[ "$(echo "$val" | tr '[:lower:]' '[:upper:]')" == "ON" ]] && OPT_FEEDBACK=1 || OPT_FEEDBACK=0
            ;;
        TIMING|TIM*)
            [[ "$(echo "$val" | tr '[:lower:]' '[:upper:]')" == "ON" ]] && OPT_TIMING=1 || OPT_TIMING=0
            ;;
        WRAP|WRA*)
            [[ "$(echo "$val" | tr '[:lower:]' '[:upper:]')" == "ON" ]] && OPT_WRAP=1 || OPT_WRAP=0
            ;;
        *)
            echo "Unknown SET parameter: $param"
            ;;
    esac
}

do_describe() {
    local table_name="$1"
    [[ -z "$table_name" ]] && { echo "Usage: DESC table_name"; return; }
    table_name=$(toupper_str "$table_name")
    execute_sql "SELECT COLUMN_NAME, DATA_TYPE, NULLABLE FROM USER_TAB_COLUMNS WHERE TABLE_NAME='${table_name}' ORDER BY COLUMN_ID" $SQL_SELECT
}

execute_sql() {
    local sql="$1" kind=${2:-}
    [[ -z "$kind" ]] && kind=$(detect_sql_kind "$sql")

    if (( !CONNECTED )); then
        echo "Not connected."
        return
    fi

    local start_time=""
    if (( OPT_TIMING )); then start_time=$SECONDS; fi

    tti_execute "$sql" $kind
    local rc=$?

    if (( rc != 0 )); then
        [[ -n "$ORA_ERRMSG" ]] && echo "$ORA_ERRMSG"
        return
    fi

    if (( kind == SQL_SELECT )); then
        # Fetch remaining rows
        while (( !FETCH_COMPLETE )); do
            local prev_nrows=$NROWS
            tti_fetch 100
            if (( NROWS == prev_nrows )); then break; fi
        done
        format_table
    else
        if (( ORA_ERROR == 0 )); then
            case $kind in
                $SQL_INSERT|$SQL_UPDATE|$SQL_DELETE)
                    if (( OPT_FEEDBACK )); then echo "${ROWS_AFFECTED} row(s) affected."; fi
                    ;;
                $SQL_PLSQL|$SQL_CALL)
                    if (( OPT_FEEDBACK )); then echo "PL/SQL procedure successfully completed."; fi
                    ;;
                *)
                    if (( OPT_FEEDBACK )); then echo "Statement executed."; fi
                    ;;
            esac
        fi
    fi

    if (( OPT_TIMING )); then
        local elapsed=$((SECONDS - start_time))
        echo "Elapsed: ${elapsed}s"
    fi
}

# =====================================================================
#  MAIN COMMAND LOOP
# =====================================================================
show_banner() {
    echo ""
    echo "OraSQL - Pure Bash Oracle Client"
    echo "Type SQL statements ending with ;"
    echo "PL/SQL blocks ending with / on a new line"
    echo "Type EXIT or QUIT to leave."
    echo ""
}

main_loop() {
    local buffer="" in_block=0 line_num=0

    while true; do
        local prompt="SQL> "
        if (( !CONNECTED )); then
            prompt="ORASQL> "
        fi
        if (( in_block )); then
            line_num=$((line_num + 1))
            prompt="$(printf '%4d ' $line_num) "
        fi

        local line
        if ! read -r -e -p "$prompt" line; then
            echo ""
            break
        fi

        # Skip empty lines (unless in block)
        if [[ -z "$line" ]] && (( !in_block )); then
            continue
        fi

        local trimmed
        trimmed=$(echo "$line" | sed 's/^[[:space:]]*//;s/[[:space:]]*$//')
        local upper_trimmed
        upper_trimmed=$(toupper_str "$trimmed")

        # Handle / to terminate PL/SQL blocks
        if (( in_block )) && [[ "$trimmed" == "/" ]]; then
            execute_sql "$buffer" $SQL_PLSQL
            buffer="" in_block=0 line_num=0
            continue
        fi

        # Accumulate block content
        if (( in_block )); then
            buffer+=$'\n'"$line"
            continue
        fi

        # Single-line commands
        case "$upper_trimmed" in
            EXIT|QUIT)
                do_disconnect
                echo "Bye."
                exit 0
                ;;
            CONN\ *|CONNECT\ *)
                local cstr="${trimmed#* }"
                do_connect "$cstr"
                continue
                ;;
            DISC|DISCONNECT)
                do_disconnect
                continue
                ;;
            SET\ *)
                handle_set "${trimmed#* }"
                continue
                ;;
            DESC\ *|DESCRIBE\ *)
                do_describe "${trimmed#* }"
                continue
                ;;
            COMMIT|COMMIT\;)
                if (( CONNECTED )); then
                    tti_commit && echo "Commit complete."
                else echo "Not connected."; fi
                continue
                ;;
            ROLLBACK|ROLLBACK\;)
                if (( CONNECTED )); then
                    tti_rollback && echo "Rollback complete."
                else echo "Not connected."; fi
                continue
                ;;
            HELP|HELP\;|\?)
                echo "Commands: SELECT, INSERT, UPDATE, DELETE, CREATE, DROP, ALTER"
                echo "          BEGIN...END / (PL/SQL blocks)"
                echo "          COMMIT, ROLLBACK"
                echo "          CONN user/pass@host:port:SID"
                echo "          DESC table_name"
                echo "          SET LINESIZE|PAGESIZE|COLSEP|PADDING|HEADING|FEEDBACK|TIMING|WRAP"
                echo "          EXIT, QUIT"
                continue
                ;;
        esac

        # Check for BEGIN/DECLARE to start a PL/SQL block
        local first_word
        first_word=$(echo "$upper_trimmed" | cut -d' ' -f1 | tr -d ';')
        if [[ "$first_word" == "BEGIN" || "$first_word" == "DECLARE" ]]; then
            buffer="$line"
            in_block=1
            line_num=1
            continue
        fi

        # Check if line ends with ;
        if [[ "$trimmed" == *";" ]]; then
            local full_sql="${buffer:+$buffer$'\n'}${line}"
            full_sql="${full_sql%;}"
            full_sql=$(echo "$full_sql" | sed 's/;[[:space:]]*$//')
            execute_sql "$full_sql"
            buffer="" in_block=0 line_num=0
        else
            # Multi-line SQL: accumulate until ;
            if [[ -z "$buffer" ]]; then
                buffer="$line"
                line_num=1
            else
                buffer+=$'\n'"$line"
                line_num=$((line_num + 1))
            fi
            in_block=1
        fi
    done
}

# =====================================================================
#  ENTRY POINT
# =====================================================================
main() {
    if [[ $# -eq 0 ]]; then
        show_banner
        echo "Usage: $0 user/pass@host:port:SID"
        echo "       $0 user/pass@host:port/service_name"
        echo "       $0 /nolog"
        exit 1
    fi

    show_banner

    local arg="$1"
    if [[ "$(toupper_str "$arg")" == "/NOLOG" ]]; then
        echo "Not connected."
    else
        do_connect "$arg" || exit 1
    fi

    main_loop
}

main "$@"
