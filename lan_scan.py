# -*- coding: utf-8 -*-
"""局域网设备清点（只用标准库）。

流程：并发 ping 一遍网段 → 读 ARP 表拿 MAC → 查厂商（内置精简表 +
可选 data/oui.txt.gz 全量表）→ 反解主机名 → 轻量端口指纹 → 合成设备清单。
扫不到也不抛异常，最多返回空表。
"""
from __future__ import annotations

import gzip
import ipaddress
import json
import os
import re
import socket
import subprocess
import threading
import time

无窗口 = 0x08000000 if os.name == "nt" else 0
本目录 = os.path.dirname(os.path.abspath(__file__))
OUI文件 = os.path.join(本目录, "data", "oui.txt.gz")

# ---------------------------------------------------------------- 常见厂商
# 内置的一小份，覆盖最常见的牌子；完整表在 data/oui.txt.gz（约 4 万条）。
_OUI = {
    "000C29": "VMware", "005056": "VMware", "080027": "VirtualBox", "525400": "QEMU",
    "001B63": "Apple", "3C0754": "Apple", "A4C361": "Apple", "F0DBE2": "Apple",
    "6C19C0": "Apple", "D89E3F": "Apple", "F0766F": "Apple", "B8E856": "Apple",
    "9C35EB": "Apple", "84291D": "Apple", "BCEC5D": "Apple", "7CD1C3": "Apple",
    "E0B52D": "Apple", "A8667F": "Apple", "689C70": "Apple", "C82A14": "Apple",
    "F01898": "Apple", "F45C89": "Apple", "5CF938": "Apple", "04D3CF": "Apple",
    "18AF61": "Apple", "20C9D0": "Apple", "28CFE9": "Apple", "34C059": "Apple",
    "40A6D9": "Apple", "48437C": "Apple", "4C57CA": "Apple", "5855CA": "Apple",
    "60FACD": "Apple", "6C709F": "Apple", "70DEE2": "Apple", "78CA39": "Apple",
    "8C2937": "Apple", "909C4A": "Apple", "9801A7": "Apple", "A45E60": "Apple",
    "B065BD": "Apple", "B8C75D": "Apple", "C0847A": "Apple", "C8BCC8": "Apple",
    "D02598": "Apple", "D49A20": "Apple", "DC2B2A": "Apple", "E4CE8F": "Apple",
    "E8802E": "Apple", "F0B479": "Apple", "F82793": "Apple", "1093E9": "Apple",
    "0018FE": "HP", "3C5282": "HP", "9457A5": "HP", "B499BA": "HP", "D48564": "HP",
    "001A11": "Google", "3C5AB4": "Google", "54B7BD": "Google", "94EB2C": "Google",
    "F4F5D8": "Google", "A47733": "Google", "CC3A61": "Google",
    "001E58": "D-Link", "1CBDB9": "D-Link", "340804": "D-Link", "78542E": "D-Link",
    "B8A386": "D-Link", "C8BE19": "D-Link", "F07D68": "D-Link",
    "0018E7": "Cisco", "0022BD": "Cisco", "001E14": "Cisco", "F09E63": "Cisco",
    "001BFC": "ASUS", "0026B7": "ASUS", "04D9F5": "ASUS", "08606E": "ASUS",
    "1C872C": "ASUS", "2C56DC": "ASUS", "3085A9": "ASUS", "382C4A": "ASUS",
    "54A050": "ASUS", "704D7B": "ASUS", "AC220B": "ASUS", "B06EBF": "ASUS",
    "D017C2": "ASUS", "F832E4": "ASUS", "049226": "ASUS",
    "0022B0": "TP-LINK", "14CC20": "TP-LINK", "1C3BF3": "TP-LINK", "50C7BF": "TP-LINK",
    "5C63BF": "TP-LINK", "6466B3": "TP-LINK", "A42BB0": "TP-LINK", "B0487A": "TP-LINK",
    "C46E1F": "TP-LINK", "D84732": "TP-LINK", "EC086B": "TP-LINK", "F4F26D": "TP-LINK",
    "F81A67": "TP-LINK", "3C84B5": "TP-LINK", "60A4D0": "TP-LINK", "0C8268": "TP-LINK",
    "0023CD": "TP-LINK", "3C52A1": "TP-LINK", "AC84C6": "TP-LINK",
    "0050F2": "Microsoft", "0017FA": "Microsoft", "281878": "Microsoft",
    "3C83B5": "Microsoft", "485073": "Microsoft", "5C1A6B": "Microsoft",
    "7C1E52": "Microsoft", "B831B5": "Microsoft", "C83F26": "Microsoft",
    "001565": "Intel", "001B21": "Intel", "0024D7": "Intel", "003EE1": "Intel",
    "3C9509": "Intel", "448500": "Intel", "5CE0C5": "Intel", "68F728": "Intel",
    "7C5CF8": "Intel", "8C1645": "Intel", "94E6F7": "Intel", "A0A8CD": "Intel",
    "B49691": "Intel", "D8FC93": "Intel", "E4A471": "Intel", "F8633F": "Intel",
    "DCA971": "Intel", "00DBDF": "Intel", "F4CE23": "Intel",
    "00E04C": "Realtek", "52540A": "Realtek", "FCAA14": "Realtek",
    "001DD3": "Samsung", "002454": "Samsung", "08373D": "Samsung", "0C715D": "Samsung",
    "18E2C2": "Samsung", "28BAB5": "Samsung", "3423BA": "Samsung", "38AA3C": "Samsung",
    "3C5A37": "Samsung", "5C0A5B": "Samsung", "78ABBB": "Samsung", "8C71F8": "Samsung",
    "A00798": "Samsung", "AC5F3E": "Samsung", "C81479": "Samsung", "D0176A": "Samsung",
    "E8508B": "Samsung", "F49F54": "Samsung", "FC1910": "Samsung",
    "001E10": "Huawei", "00259E": "Huawei", "0022A1": "Huawei", "0034FE": "Huawei",
    "04BD70": "Huawei", "0C37DC": "Huawei", "18C58A": "Huawei", "20F3A3": "Huawei",
    "2C55D3": "Huawei", "308730": "Huawei", "3CDFBD": "Huawei", "48AD08": "Huawei",
    "5C7D5E": "Huawei", "643E8C": "Huawei", "6C92BF": "Huawei", "70A8E3": "Huawei",
    "84A8E4": "Huawei", "8C0D76": "Huawei", "9017AC": "Huawei", "9CB2B2": "Huawei",
    "A0F3C1": "Huawei", "B0A5FF": "Huawei", "C8D15E": "Huawei", "D0D04B": "Huawei",
    "E0247F": "Huawei", "F4C714": "Huawei", "F83DFF": "Huawei",
    "1C77F6": "Xiaomi", "286C07": "Xiaomi", "34CE00": "Xiaomi", "3C9C0F": "Xiaomi",
    "50EC50": "Xiaomi", "640980": "Xiaomi", "64B473": "Xiaomi", "742344": "Xiaomi",
    "7802F8": "Xiaomi", "8CBEBE": "Xiaomi", "9C99A0": "Xiaomi", "A0817A": "Xiaomi",
    "AC1D06": "Xiaomi", "B0E235": "Xiaomi", "C46AB7": "Xiaomi", "D4970B": "Xiaomi",
    "F0B429": "Xiaomi", "F48CEB": "Xiaomi", "FC64BA": "Xiaomi", "009EC8": "Xiaomi",
    "28E31F": "Xiaomi", "3CB72B": "Xiaomi", "5866BA": "Xiaomi", "74A58C": "Xiaomi",
    "4CC64C": "Xiaomi", "B850D8": "Xiaomi", "64CC2E": "Xiaomi", "F8A45F": "Xiaomi",
    "0018AF": "OPPO", "5C1B16": "OPPO", "7C1C4E": "OPPO", "A0A4C5": "OPPO",
    "C098E5": "OPPO", "E8BBA8": "OPPO",
    "2C97A8": "vivo", "50527E": "vivo", "8C34FD": "vivo", "D0E72F": "vivo",
    "F42981": "vivo",
    "001DBA": "Sony", "0024BE": "Sony", "30F9ED": "Sony", "78843C": "Sony",
    "A86518": "Sony", "FC0FE6": "Sony",
    "001B2F": "NETGEAR", "0026F2": "NETGEAR", "2C3033": "NETGEAR", "44944A": "NETGEAR",
    "4C60DE": "NETGEAR", "841B5E": "NETGEAR", "9C3DCF": "NETGEAR", "B03956": "NETGEAR",
    "C43DC7": "NETGEAR", "E091F5": "NETGEAR", "E46F13": "NETGEAR",
    "001479": "Nintendo", "0009BF": "Nintendo", "345C40": "Nintendo", "0017D1": "Nintendo",
    "001D7E": "Ubiquiti", "0418D6": "Ubiquiti", "24A43C": "Ubiquiti",
    "44D9E7": "Ubiquiti", "687251": "Ubiquiti", "788A20": "Ubiquiti",
    "FCE8A2": "Ubiquiti", "B4FBE4": "Ubiquiti",
    "001132": "Synology", "0011D8": "Synology", "9009D0": "Synology",
    "002438": "Brother", "008077": "Brother", "30055C": "Brother",
    "0021B7": "Lexmark", "002000": "Lexmark",
    "3C2EFF": "Espressif", "246F28": "Espressif", "5CDF86": "Espressif",
    "7C9EB2": "Espressif", "84F3EB": "Espressif", "A020A6": "Espressif",
    "B4E62D": "Espressif", "C41CFF": "Espressif", "D8BFC0": "Espressif",
    "18FE34": "Espressif", "E8DB84": "Espressif",
    "0011E0": "Tuya", "50F14A": "Tuya", "D8F15B": "Tuya",
    "0009B0": "Hon Hai", "001E75": "Hon Hai", "0024B2": "Hon Hai",
    "1C4BD6": "AzureWave", "28C2DD": "AzureWave", "A4DA22": "Broadcom",
    "0C9D92": "ASUS", "1C1B0D": "GIGA-BYTE", "50E549": "GIGA-BYTE",
    "94DE80": "GIGA-BYTE", "B42E99": "GIGA-BYTE",
}

# 品牌名简化：把长公司名压成能认出来的牌子
_品牌关键词 = [
    ("Xiaomi", "小米"), ("Huawei", "华为"), ("Apple", "Apple"), ("Samsung", "三星"),
    ("OPPO", "OPPO"), ("vivo", "vivo"), ("OnePlus", "一加"), ("Honor", "荣耀"),
    ("TP-LINK", "TP-LINK"), ("TP-Link", "TP-LINK"), ("D-Link", "D-Link"),
    ("NETGEAR", "NETGEAR"), ("Tenda", "腾达"), ("Mercury", "水星"),
    ("H3C", "H3C"), ("Ruijie", "锐捷"), ("Ubiquiti", "Ubiquiti"),
    ("Hikvision", "海康威视"), ("Dahua", "大华"), ("Uniview", "宇视"),
    ("Espressif", "乐鑫"), ("Tuya", "涂鸦"), ("Yeelight", "Yeelight"),
    ("Yeelink", "Yeelight"), ("Roborock", "石头科技"), ("Lumi", "绿米"),
    ("Aqara", "绿米"), ("Sonos", "Sonos"), ("Bose", "Bose"),
    ("Intel", "Intel"), ("Realtek", "Realtek"), ("Broadcom", "Broadcom"),
    ("Qualcomm", "高通"), ("Atheros", "高通"), ("MediaTek", "联发科"),
    ("Murata", "村田"), ("AzureWave", "海华"), ("Liteon", "光宝"),
    ("Hon Hai", "富士康"), ("Foxconn", "富士康"), ("ASUSTek", "华硕"),
    ("ASUS", "华硕"), ("GIGA-BYTE", "技嘉"), ("Gigabyte", "技嘉"),
    ("Micro-Star", "微星"), ("MSI", "微星"), ("Dell", "Dell"),
    ("Hewlett", "惠普"), ("HP ", "惠普"), ("Lenovo", "联想"),
    ("Synology", "群晖"), ("QNAP", "威联通"), ("Google", "Google"),
    ("Amazon", "Amazon"), ("Nintendo", "任天堂"), ("Sony", "索尼"),
    ("Brother", "兄弟"), ("Canon", "佳能"), ("Seiko Epson", "爱普生"),
    ("Xerox", "施乐"), ("Ricoh", "理光"), ("Lexmark", "利盟"),
    ("TP-LINK", "TP-LINK"), ("Cisco", "思科"), ("MERCURY", "水星"),
    ("Raspberry", "树莓派"), ("Espressif", "乐鑫"), ("Nokia", "诺基亚"),
    ("Motorola", "摩托罗拉"), ("ZTE", "中兴"), ("Meizu", "魅族"),
]

_厂商_手机 = ("Apple", "Huawei", "Xiaomi", "OPPO", "vivo", "Samsung", "Sony",
              "Motorola", "Nokia", "OnePlus", "荣耀", "中兴", "魅族", "一加")
_厂商_电脑 = ("Intel", "Realtek", "ASUS", "华硕", "GIGA-BYTE", "技嘉", "Microsoft",
              "HP", "惠普", "Dell", "Lenovo", "联想", "微星", "Apple")
# 只放"专做路由/网络"的牌子：小米、华为什么都做，放进来会把音箱灯泡全认成路由器
_厂商_路由 = ("TP-LINK", "D-Link", "NETGEAR", "Cisco", "思科", "Ubiquiti",
              "腾达", "水星", "锐捷", "H3C")

_端口_含义 = {
    445: "SMB", 139: "NetBIOS", 3389: "远程桌面", 8080: "Web", 80: "HTTP",
    443: "HTTPS", 22: "SSH", 21: "FTP", 23: "Telnet", 62078: "iPhone",
    8008: "Cast", 8009: "Cast", 9100: "打印", 515: "打印", 554: "摄像头",
    5000: "NAS", 53: "DNS", 1900: "DLNA", 5353: "mDNS", 9999: "小米电视",
    7000: "AirPlay", 49152: "UPnP",
}

_名字_类型 = [
    (("iphone",), "手机"),
    (("ipad",), "平板"),
    (("macbook", "imac", "mac-mini", "macmini", "mac-pro"), "Mac"),
    (("redmi", "poco", "honor", "huawei", "vivo", "oppo", "oneplus", "realme",
      "pixel", "mi-1", "xiaomi-1", "mate", "nova", "galaxy", "sm-g"), "手机"),
    (("light", "lamp", "bulb", "yeelight", "strip", "desk-lamp"), "智能灯"),
    (("plug", "socket", "switch", "cuco", "sonoff", "power-strip"), "智能插座"),
    (("camera", "ipc", "cctv", "chuangmi_cam", "doorbell"), "摄像头"),
    (("soundbox", "speaker", "sound", "alexa", "homepod", "echo"), "音箱"),
    (("humidifier", "purifier", "fan", "heater", "kettle", "cooker", "vacuum",
      "aircondition", "deerma"), "家电"),
    (("tvbox", "mitv", "androidtv", "-tv", "projector", "beamer"), "电视 / 盒子"),
    (("printer", "mfp", "laserjet", "officejet", "deskjet"), "打印机"),
    (("diskstation", "synology", "qnap", "nas"), "NAS"),
    (("xiaoqiang", "router", "gateway", "openwrt", "mercury", "tenda"), "路由器"),
    (("desktop-", "laptop-", "thinkpad", "legion", "omen", "ideapad", "yoga"),
     "电脑"),
]

_oui全量: dict[str, str] | None = None


def _加载全量表() -> dict[str, str]:
    global _oui全量
    if _oui全量 is not None:
        return _oui全量
    _oui全量 = {}
    try:
        with gzip.open(OUI文件, "rt", encoding="utf-8", errors="replace") as f:
            for 行 in f:
                部分 = 行.rstrip("\n").split("\t", 1)
                if len(部分) == 2 and len(部分[0]) == 6:
                    _oui全量[部分[0].upper()] = 部分[1]
    except Exception:
        pass
    return _oui全量


def 品牌(原始: str) -> str:
    if not 原始:
        return ""
    for 关键词, 短名 in _品牌关键词:
        if 关键词.lower() in 原始.lower():
            return 短名
    名 = 原始
    for 尾 in ("Corporate", "Technologies", "Technology", "Communications",
               "Electronics", " Computer", " Networks"):
        名 = 名.replace(尾, "").strip()
    名 = re.sub(r"^(Beijing|Shenzhen|Hangzhou|Shanghai|Guangzhou|Chengdu)\s+", "", 名)
    return 名.strip() or 原始


def 厂商(mac: str) -> str:
    """MAC → 能认出牌子的厂商名；认不出返回空串。"""
    干 = re.sub(r"[^0-9A-Fa-f]", "", mac or "").upper()
    if len(干) < 6:
        return ""
    前缀 = 干[:6]
    if 前缀 in _OUI:
        return 品牌(_OUI[前缀])
    全 = _加载全量表()
    if 前缀 in 全:
        return 品牌(全[前缀])
    try:
        if int(干[1], 16) & 2:
            return "随机 MAC"
    except Exception:
        pass
    return ""


def _限时调用(函数, 参数, 超时):
    盒子 = []

    def 跑():
        try:
            盒子.append(函数(*参数))
        except Exception:
            盒子.append(None)

    线程 = threading.Thread(target=跑, daemon=True)
    线程.start()
    线程.join(超时)
    return 盒子[0] if 盒子 else None


# ---------------------------------------------------------------- ICMP

_icmp = None


def _初始化ICMP():
    """系统自带 IcmpSendEcho：不创建进程，扫一个 /24 只要一两秒。"""
    global _icmp
    if _icmp is not None:
        return _icmp
    try:
        import ctypes
        from ctypes import wintypes
        iphlp = ctypes.WinDLL("iphlpapi", use_last_error=True)

        class IP_OPTION_INFORMATION(ctypes.Structure):
            _fields_ = [("Ttl", ctypes.c_ubyte), ("Tos", ctypes.c_ubyte),
                        ("Flags", ctypes.c_ubyte), ("OptionsSize", ctypes.c_ubyte),
                        ("OptionsData", ctypes.c_void_p)]

        class ICMP_ECHO_REPLY(ctypes.Structure):
            _fields_ = [("Address", wintypes.ULONG), ("Status", wintypes.ULONG),
                        ("RoundTripTime", wintypes.ULONG), ("DataSize", wintypes.USHORT),
                        ("Reserved", wintypes.USHORT), ("Data", ctypes.c_void_p),
                        ("Options", IP_OPTION_INFORMATION)]

        iphlp.IcmpCreateFile.restype = wintypes.HANDLE
        iphlp.IcmpSendEcho.argtypes = [
            wintypes.HANDLE, wintypes.ULONG, ctypes.c_void_p, wintypes.WORD,
            ctypes.POINTER(IP_OPTION_INFORMATION), ctypes.c_void_p,
            wintypes.DWORD, wintypes.DWORD]
        iphlp.IcmpSendEcho.restype = wintypes.DWORD
        iphlp.IcmpCloseHandle.argtypes = [wintypes.HANDLE]
        _icmp = (ctypes, wintypes, iphlp, ICMP_ECHO_REPLY, ctypes.sizeof(ICMP_ECHO_REPLY))
    except Exception:
        _icmp = False
    return _icmp


def 快速ping(ip: str, 等待毫秒: int = 400):
    """用 IcmpSendEcho 打一个 echo。返回 (通, 延迟毫秒)；不可用时返回 None。"""
    环境 = _初始化ICMP()
    if not 环境:
        return None
    try:
        ctypes, wintypes, iphlp, 结构, 结构大小 = 环境
        import struct
        句柄 = iphlp.IcmpCreateFile()
        if not 句柄 or 句柄 == ctypes.c_void_p(-1).value:
            return None
        try:
            地址 = struct.unpack("<I", socket.inet_aton(ip))[0]
            请求 = ctypes.create_string_buffer(b"503-console-ping", 16)
            回复 = ctypes.create_string_buffer(结构大小 + 64)
            个数 = iphlp.IcmpSendEcho(句柄, 地址, ctypes.cast(请求, ctypes.c_void_p), 16,
                                   None, ctypes.cast(回复, ctypes.c_void_p),
                                   len(回复), int(等待毫秒))
            if 个数 == 0:
                return False, None
            结果 = ctypes.cast(回复, ctypes.POINTER(结构)).contents
            if 结果.Status == 0:
                return True, float(结果.RoundTripTime)
            return False, None
        finally:
            iphlp.IcmpCloseHandle(句柄)
    except Exception:
        return None


def _ping(ip: str, 等待毫秒: int = 200):
    """返回 (通, 延迟毫秒)。优先走原生 ICMP，实在不行才退回 ping.exe。"""
    结果 = 快速ping(ip, max(300, 等待毫秒))
    if 结果 is not None:
        return 结果
    try:
        结果 = subprocess.run(
            ["ping", "-n", "1", "-w", str(等待毫秒), ip],
            capture_output=True, timeout=3, creationflags=无窗口)
        文本 = 结果.stdout.decode("gbk", "replace")
        if 结果.returncode == 0 and re.search(r"TTL[=:]\s*\d+", 文本, re.I):
            匹配 = re.search(r"[=<]\s*(\d+(?:\.\d+)?)\s*ms", 文本)
            return True, float(匹配.group(1)) if 匹配 else 0.0
    except Exception:
        pass
    return False, None


# 米家设备靠主机名前缀认，不碰协议（局域网控制默认关着）
_米家型号 = {
    "chuangmi": ("摄像头", "小白/小方摄像头"),
    "yeelink": ("智能灯", "Yeelight"),
    "miio": ("智能设备", "米家"),
    "miai": ("音箱", "小米音箱"),
    "miaisoundbox": ("音箱", "小米音箱"),
    "cuco": ("智能插座", "米家插座"),
    "lumi": ("传感器", "绿米"),
    "deerma": ("家电", "德尔玛"),
    "roborock": ("扫地机", "石头"),
    "rockrobo": ("扫地机", "石头"),
    "zhimi": ("净化器", "智米"),
    "dmaker": ("风扇", "智米"),
    "hmi": ("投影", "米家投影"),
    "viomi": ("家电", "云米"),
    "qmi": ("智能设备", "青米"),
}


def 猜米家(名: str, 厂商: str = "", 端口们=None) -> tuple:
    """返回 (是否米家, 类型, 型号说明)。手机/平板/笔记本不算。"""
    原 = (名 or "").lower()
    if any(k in 原 for k in ("iphone", "ipad", "pad", "redmi", "phone",
                             "android", "xiaomi", "book", "laptop")):
        return False, "", ""
    小写 = 原.replace("-", "").replace("_", "").replace(".", "")
    for 前缀, (类型, 牌子) in _米家型号.items():
        if 前缀 in 小写:
            return True, 类型, "%s %s" % (牌子, 前缀)
    if 厂商 == "小米":
        return True, "智能设备", "米家"
    return False, "", ""


def _读ARP() -> dict:
    表 = {}
    try:
        结果 = subprocess.run(["arp", "-a"], capture_output=True, timeout=6,
                              creationflags=无窗口)
        文本 = 结果.stdout.decode("gbk", "replace")
    except Exception:
        return 表
    for 行 in 文本.splitlines():
        匹配 = re.match(
            r"\s*(\d{1,3}(?:\.\d{1,3}){3})\s+([0-9a-fA-F]{2}(?:[-:][0-9a-fA-F]{2}){5})",
            行)
        if not 匹配:
            continue
        ip, mac = 匹配.group(1), 匹配.group(2).replace("-", ":").lower()
        if mac in ("ff:ff:ff:ff:ff:ff", "00:00:00:00:00:00"):
            continue
        表[ip] = mac
    return 表


def 本机IP() -> str:
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.settimeout(0.5)
        s.connect(("223.5.5.5", 80))
        ip = s.getsockname()[0]
        s.close()
        return ip
    except Exception:
        return "127.0.0.1"


def 默认网关(本机: str = "") -> str:
    try:
        结果 = subprocess.run(["ipconfig"], capture_output=True, timeout=6,
                              creationflags=无窗口)
        文本 = 结果.stdout.decode("gbk", "replace")
    except Exception:
        return ""
    本机 = 本机 or 本机IP()
    块们, 当前 = [], []
    for 行 in 文本.splitlines():
        if 行 and not 行[0].isspace() and 行.rstrip().endswith(":"):
            if 当前:
                块们.append(当前)
            当前 = []
        当前.append(行)
    if 当前:
        块们.append(当前)
    for 块 in 块们:
        合 = "\n".join(块)
        if 本机 in 合:
            匹配 = re.search(r"默认网关[^\d]*(\d{1,3}(?:\.\d{1,3}){3})", 合)
            if 匹配:
                return 匹配.group(1)
    匹配 = re.search(r"默认网关[^\d]*(\d{1,3}(?:\.\d{1,3}){3})", 文本)
    return 匹配.group(1) if 匹配 else ""


def 清名(名: str) -> str:
    """小米那圈设备的主机名后面爱挂 _mibtXXXX，去掉好看点。"""
    if not 名:
        return ""
    名 = re.sub(r"_mibt[0-9A-Fa-f]{4,}$", "", 名)
    名 = re.sub(r"^(deerma|chuangmi|cuco|yeelink)_", lambda m: m.group(1) + "-", 名)
    return 名.strip("-_ ")


def _反解(ip: str) -> str:
    try:
        名 = socket.gethostbyaddr(ip)[0]
        return 名.split(".")[0] if 名 else ""
    except Exception:
        return ""


def _端口指纹(ip: str, 端口们, 超时=0.22) -> list:
    开 = []

    def 测(端口):
        try:
            s = socket.socket()
            s.settimeout(超时)
            if s.connect_ex((ip, 端口)) == 0:
                开.append(端口)
            s.close()
        except Exception:
            pass

    线程们 = [threading.Thread(target=测, args=(p,), daemon=True) for p in 端口们]
    for t in 线程们:
        t.start()
    for t in 线程们:
        t.join(1.0)
    return sorted(开)


def 猜类型(ip: str, 端口, 厂: str, 名称: str, 本机: str, 网关: str) -> str:
    if ip == 本机:
        return "本机"
    if 网关 and ip == 网关:
        return "路由器"
    名 = (名称 or "").lower()
    for 关键词们, 类型 in _名字_类型:
        if any(k in 名 for k in 关键词们):
            return 类型
    if 445 in 端口 or 3389 in 端口:
        return "Windows 电脑"
    if 22 in 端口:
        return "Linux 设备"
    if 62078 in 端口:
        return "iPhone"
    if 9100 in 端口 or 515 in 端口:
        return "打印机"
    if 554 in 端口:
        return "摄像头"
    if 8009 in 端口 or 7000 in 端口:
        return "电视 / 音箱"
    if 厂 in _厂商_路由:
        return "路由器"
    if 厂 in _厂商_手机:
        return "手机 / 平板"
    if 厂 in _厂商_电脑:
        return "电脑"
    if 80 in 端口 or 8080 in 端口 or 443 in 端口:
        return "网页设备"
    if 厂:
        return "联网设备"
    return "未知设备"


class 扫描器:
    """一次扫描：并发 ping → ARP → 指纹。缓存首次发现时间。"""

    常用端口 = (445, 139, 3389, 22, 80, 443, 8080, 62078, 8009, 9100, 554, 5000)

    def __init__(self, 网段: str = "", 别名: dict | None = None,
                 缓存路径: str | None = None):
        self.别名 = dict(别名 or {})
        self.缓存路径 = 缓存路径
        self.本机 = 本机IP()
        # 配置里的网段跟本机实际网段对不上（换了网络、连了热点）就用本机的，
        # 否则会对着一个早就没了的网段扫，界面永远 0 台
        本机段 = self.本机.rsplit(".", 1)[0] + ".0/24" if self.本机.count(".") == 3 else 网段
        配置段 = (网段 or "").rsplit(".", 1)[0] + ".0/24" if (网段 or "").count(".") == 3 else ""
        self.网段 = 本机段 if (配置段 and 本机段 != 配置段) else (网段 or 本机段)
        self._网段说明 = "" if self.网段 == (网段 or "") else "（本机在 %s，已自动切换到本机网段）" % 本机段
        self.网关 = 默认网关(self.本机)
        self._缓存 = self._读缓存()
        self._锁 = threading.Lock()
        self.设备表: dict[str, dict] = {}
        # 先把上次的缓存摆出来，界面不用等扫描就能看到熟悉的设备
        now = time.time()
        for ip, 旧 in (self._缓存 or {}).items():
            厂 = 品牌(旧.get("厂商") or "")
            if 厂 in ("", "未知厂商"):
                厂 = 厂商(旧.get("mac", "")) or "未知厂商"
            端口 = 旧.get("端口") or []
            名 = 旧.get("名称") or ""
            self.设备表[ip] = {
                "ip": ip, "mac": 旧.get("mac", ""), "厂商": 厂, "名称": 名,
                "别名": self.别名.get(ip, ""), "在线": False, "延迟": None,
                "端口": 端口, "首次": 旧.get("首次") or now,
                "最近": 旧.get("最近") or 0,
                "类型": 猜类型(ip, 端口, 厂, 名, self.本机, self.网关),
                "本机": ip == self.本机,
            }
        self.上次扫描 = 0.0
        self.扫描耗时 = 0.0
        self.扫描中 = False
        self.错误 = ""

    # ---------------------------------------------------------- 缓存
    def _读缓存(self) -> dict:
        if not self.缓存路径 or not os.path.exists(self.缓存路径):
            return {}
        try:
            with open(self.缓存路径, "r", encoding="utf-8") as f:
                return json.load(f) or {}
        except Exception:
            return {}

    def _写缓存(self):
        if not self.缓存路径:
            return
        try:
            os.makedirs(os.path.dirname(self.缓存路径), exist_ok=True)
            精简 = {ip: {k: v for k, v in 值.items()
                        if k in ("mac", "首次", "名称", "厂商", "端口")}
                    for ip, 值 in self.设备表.items()}
            with open(self.缓存路径, "w", encoding="utf-8") as f:
                json.dump(精简, f, ensure_ascii=False, indent=1)
        except Exception:
            pass

    # ---------------------------------------------------------- 扫描
    def 扫描一次(self, 快速: bool = False) -> list[dict]:
        """快速=True 只 ping 已知设备（很轻），用来刷在线状态；
        发现新设备要靠全量扫（每 5 分钟一次，或者手动点重新扫描）。"""
        with self._锁:
            if self.扫描中:
                return self.快照()
            self.扫描中 = True
        try:
            return self._扫描(快速)
        finally:
            self.扫描中 = False

    def _扫描(self, 快速: bool = False) -> list[dict]:
        开始 = time.time()
        self.错误 = ""
        # 换网络了（搬到别的宿舍 / 连了热点）→ 旧网段的设备全没了意义
        段们 = self.网段.rsplit(".", 1)[0] if getattr(self, "网段", "") else ""
        if getattr(self, "_上次段", None) and 段们 and self._上次段 != 段们:
            self.设备表 = {}
            self.错误 = "网络变了（%s → %s）" % (self._上次段, 段们)
        self._上次段 = 段们
        try:
            网络 = ipaddress.ip_network(self.网段, strict=False)
        except Exception:
            self.错误 = "网段格式不对：%s" % self.网段
            return self.快照()

        if 快速 and self.设备表:
            目标 = [ip for ip, d in self.设备表.items() if d.get("在线") or d.get("mac")]
            if self.网关 and self.网关 not in 目标:
                目标.append(self.网关)
            if self.本机 and self.本机 not in 目标:
                目标.append(self.本机)
        else:
            目标 = [str(x) for x in 网络.hosts()]
            if len(目标) > 512:
                目标 = 目标[:512]

        结果: dict[str, tuple] = {}
        队列 = list(目标)
        队列锁 = threading.Lock()

        def 工人():
            while True:
                with 队列锁:
                    if not 队列:
                        return
                    ip = 队列.pop()
                通, 延迟 = _ping(ip, 150 if 快速 else 200)
                if 通:
                    结果[ip] = (True, 延迟)

        线程们 = [threading.Thread(target=工人, daemon=True) for _ in range(64)]
        for t in 线程们:
            t.start()
        for t in 线程们:
            t.join(30)

        时间 = time.time()
        arp = _读ARP()
        在线 = set(结果) | {ip for ip in arp if ip in 目标}

        # 反解主机名 / 端口指纹最慢，只给"没啥资料"的设备补，
        # 而且并行补、总共只等 2.5 秒 —— 以前串行一个个等，能拖十几秒
        待补 = []
        for ip in 在线:
            旧 = self.设备表.get(ip) or self._缓存.get(ip) or {}
            if not 旧.get("名称") or not 旧.get("端口"):
                待补.append(ip)
        补充: dict[str, tuple] = {}
        补充锁 = threading.Lock()

        def 补(ip):
            名 = _限时调用(_反解, (ip,), 0.7) or ""
            端口 = _端口指纹(ip, self.常用端口, 超时=0.18)
            with 补充锁:
                补充[ip] = (名, 端口)

        补线程 = []
        for ip in 待补[:10]:
            th = threading.Thread(target=补, args=(ip,), daemon=True)
            th.start()
            补线程.append(th)
        截止 = time.time() + 2.5
        for th in 补线程:
            th.join(max(0.0, 截止 - time.time()))

        新表 = {}
        for ip in 在线:
            mac = arp.get(ip, "")
            旧 = self.设备表.get(ip) or self._缓存.get(ip) or {}
            名称 = 旧.get("名称") or ""
            厂 = 品牌(旧.get("厂商") or "") or 厂商(mac)
            端口 = 旧.get("端口") or []
            首次 = 旧.get("首次") or 时间

            if ip in 补充:
                名, 新端口 = 补充[ip]
                if 名 and not re.fullmatch(r"[\d\-.]+", 名):
                    名称 = 清名(名)
                if 新端口:
                    端口 = 新端口
            if not 厂 or 厂 in ("未知厂商",):
                厂 = 厂商(mac) or "未知厂商"

            新表[ip] = {
                "ip": ip,
                "mac": mac,
                "厂商": 厂,
                "名称": 名称,
                "别名": self.别名.get(ip, ""),
                "在线": True,
                "延迟": 结果.get(ip, (True, None))[1],
                "端口": 端口,
                "首次": 首次,
                "最近": 时间,
                "类型": 猜类型(ip, 端口, 厂, 名称, self.本机, self.网关),
                "米家": 猜米家(名称, 厂, 端口)[0],
                "米家型号": 猜米家(名称, 厂, 端口)[2],
                "本机": ip == self.本机,
            }

        # 这次没扫到的老设备标离线，但留在表里，方便看"掉线了"
        for ip, 旧 in self.设备表.items():
            if ip in 新表:
                continue
            副本 = dict(旧)
            副本.update({"在线": False, "延迟": None,
                        "别名": self.别名.get(ip, 副本.get("别名", ""))})
            新表[ip] = 副本

        self.设备表 = 新表
        self.上次扫描 = time.time()
        self.扫描耗时 = self.上次扫描 - 开始
        self._写缓存()
        return self.快照()

    def 快照(self) -> list[dict]:
        表 = list(self.设备表.values())
        表.sort(key=lambda d: (not d.get("在线"), _ip键(d["ip"])))
        return 表

    def 在线数(self) -> int:
        return sum(1 for d in self.设备表.values() if d.get("在线"))

    @staticmethod
    def 端口说明(端口们) -> str:
        return " · ".join(_端口_含义.get(p, str(p)) for p in 端口们[:4])


def _ip键(ip: str):
    try:
        return tuple(int(x) for x in ip.split("."))
    except Exception:
        return (999, 999, 999, 999)


def 试跑():
    扫 = 扫描器(缓存路径=os.path.join(本目录, "data", "设备缓存.json"))
    表 = 扫.扫描一次()
    print("本机 %s  网关 %s  在线 %d  用时 %.1fs" % (
        扫.本机, 扫.网关, 扫.在线数(), 扫.扫描耗时))
    for d in 表:
        print("  %-15s %-17s %-12s %-12s %s" % (
            d["ip"], d["mac"] or "-", d.get("厂商", ""), d.get("类型", ""),
            d.get("名称", "") or ""))


# ---------------------------------------------------------------- 命令行入口
def main(argv=None):
    import argparse

    ap = argparse.ArgumentParser(
        prog="lan_scan",
        description="局域网设备清点：ICMP + ARP 双路发现，IEEE OUI 离线库识别厂商，附端口指纹。")
    ap.add_argument("-c", "--cidr", default="",
                    help="要扫的网段，例如 192.168.1.0/24；不填则跟随本机网段")
    ap.add_argument("-j", "--json", default="",
                    help="把结果写成 JSON 文件（默认只打印表格）")
    ap.add_argument("--no-cache", action="store_true", help="不读写设备缓存")
    ap.add_argument("--cache", default="data/设备缓存.json",
                    help="缓存文件路径（默认 data/设备缓存.json）")
    a = ap.parse_args(argv)

    缓存 = "" if a.no_cache else os.path.join(本目录, a.cache)
    扫 = 扫描器(网段=a.cidr, 缓存路径=缓存)
    表 = 扫.扫描一次()

    print("本机 %s   网关 %s   网段 %s" % (扫.本机, 扫.网关, 扫.网段))
    print("在线 %d 台   耗时 %.1fs%s" % (扫.在线数(), 扫.扫描耗时, 扫._网段说明))
    print()
    print("%-15s %-18s %-20s %-10s %s" % ("IP", "MAC", "厂商", "类型", "端口/名称"))
    for d in 表:
        if not d.get("在线"):
            continue
        print("%-15s %-18s %-20s %-10s %s" % (
            d["ip"], d["mac"] or "-", (d.get("厂商") or "")[:20],
            d.get("类型", ""), 扫描器.端口说明(d.get("端口") or []) or d.get("名称", "")))

    if a.json:
        路径 = a.json if os.path.isabs(a.json) else os.path.join(os.getcwd(), a.json)
        with open(路径, "w", encoding="utf-8") as f:
            json.dump({"本机": 扫.本机, "网关": 扫.网关, "网段": 扫.网段,
                       "耗时": 扫.扫描耗时, "设备": 表}, f, ensure_ascii=False, indent=1)
        print("\n已写出 %s（%d 条）" % (路径, len(表)))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
