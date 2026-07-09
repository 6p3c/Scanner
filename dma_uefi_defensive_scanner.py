#!/usr/bin/env python3
"""
Scanner defensivo para indícios de DMA/Firmware/UEFI tampering em Windows.

IMPORTANTE:
- Coleta somente informações por APIs/comandos documentados e logs.
- Não implementa bypass, exploração ou técnicas ofensivas.
"""

from __future__ import annotations

import argparse
import ctypes
import datetime as dt
import json
import os
import platform
import re
import subprocess
from dataclasses import dataclass, asdict
from pathlib import Path
from typing import Any


@dataclass
class Alert:
    tipo: str
    evidencia: str
    coleta: str
    horario: str
    risco: str
    explicacao: str
    recomendacao: str


def now_iso() -> str:
    return dt.datetime.utcnow().replace(microsecond=0).isoformat() + "Z"


def run_cmd(cmd: list[str]) -> dict[str, Any]:
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
        return {
            "cmd": " ".join(cmd),
            "returncode": proc.returncode,
            "stdout": proc.stdout.strip(),
            "stderr": proc.stderr.strip(),
        }
    except Exception as exc:
        return {"cmd": " ".join(cmd), "error": str(exc)}


def read_reg(path: str, name: str) -> dict[str, Any]:
    return run_cmd(["reg", "query", path, "/v", name])


def parse_reg_dword(out: str) -> int | None:
    m = re.search(r"REG_DWORD\s+0x([0-9a-fA-F]+)", out)
    return int(m.group(1), 16) if m else None


def parse_reg_text(out: str) -> str | None:
    m = re.search(r"REG_\w+\s+(.+)$", out, flags=re.MULTILINE)
    return m.group(1).strip() if m else None


def collect_secure_boot() -> dict[str, Any]:
    if platform.system() != "Windows":
        return {"supported": False, "reason": "not_windows"}
    key = r"HKLM\SYSTEM\CurrentControlSet\Control\SecureBoot\State"
    q = read_reg(key, "UEFISecureBootEnabled")
    value = parse_reg_dword(q.get("stdout", ""))
    return {"supported": True, "reg": q, "enabled": bool(value) if value is not None else None}


def collect_tpm() -> dict[str, Any]:
    if platform.system() != "Windows":
        return {"supported": False, "reason": "not_windows"}
    ps = run_cmd(
        [
            "powershell",
            "-NoProfile",
            "-Command",
            "Get-Tpm | ConvertTo-Json -Compress",
        ]
    )
    parsed: dict[str, Any] | None = None
    if ps.get("stdout"):
        try:
            parsed = json.loads(ps["stdout"])
        except json.JSONDecodeError:
            parsed = None
    return {"supported": True, "raw": ps, "data": parsed}


def collect_hvci_device_guard() -> dict[str, Any]:
    if platform.system() != "Windows":
        return {"supported": False, "reason": "not_windows"}
    ps = run_cmd(
        [
            "powershell",
            "-NoProfile",
            "-Command",
            "Get-CimInstance -ClassName Win32_DeviceGuard -Namespace root\\Microsoft\\Windows\\DeviceGuard | ConvertTo-Json -Compress",
        ]
    )
    data = None
    if ps.get("stdout"):
        try:
            data = json.loads(ps["stdout"])
        except json.JSONDecodeError:
            data = None
    return {"supported": True, "raw": ps, "data": data}


def collect_bcd() -> dict[str, Any]:
    if platform.system() != "Windows":
        return {"supported": False, "reason": "not_windows"}
    out = run_cmd(["bcdedit", "/enum", "{current}"])
    return {"supported": True, "raw": out}


def collect_drivers() -> dict[str, Any]:
    if platform.system() != "Windows":
        return {"supported": False, "reason": "not_windows"}
    ps = run_cmd(
        [
            "powershell",
            "-NoProfile",
            "-Command",
            "Get-CimInstance Win32_PnPSignedDriver | Select-Object DeviceName,DriverVersion,DriverProviderName,InfName,IsSigned,DriverDate,DriverName | ConvertTo-Json -Compress",
        ]
    )
    data = []
    if ps.get("stdout"):
        try:
            decoded = json.loads(ps["stdout"])
            data = decoded if isinstance(decoded, list) else [decoded]
        except json.JSONDecodeError:
            data = []
    return {"supported": True, "raw": ps, "data": data}


def collect_pcie_usb4() -> dict[str, Any]:
    if platform.system() != "Windows":
        return {"supported": False, "reason": "not_windows"}
    ps = run_cmd(
        [
            "powershell",
            "-NoProfile",
            "-Command",
            "Get-PnpDevice -PresentOnly | Select-Object FriendlyName,Class,InstanceId,Manufacturer,Status | ConvertTo-Json -Compress",
        ]
    )
    data = []
    if ps.get("stdout"):
        try:
            decoded = json.loads(ps["stdout"])
            data = decoded if isinstance(decoded, list) else [decoded]
        except json.JSONDecodeError:
            data = []
    return {"supported": True, "raw": ps, "data": data}


def collect_kernel_dma_protection() -> dict[str, Any]:
    if platform.system() != "Windows":
        return {"supported": False, "reason": "not_windows"}
    # Valor de exemplo documentado via Device Guard readiness / System Information é variável por hardware/OEM.
    # Aqui coletamos Device Guard e inferimos status quando possível.
    dg = collect_hvci_device_guard()
    return {"supported": True, "source": "Win32_DeviceGuard", "data": dg.get("data"), "raw": dg.get("raw")}


def collect_boot_mode() -> dict[str, Any]:
    if platform.system() != "Windows":
        return {"supported": False, "reason": "not_windows"}
    firmware = ctypes.windll.kernel32.GetFirmwareType
    value = ctypes.c_uint(0)
    ok = firmware(ctypes.byref(value))
    mode = {1: "Unknown", 2: "BIOS/Legacy", 3: "UEFI"}.get(value.value, "Unknown") if ok else "Unknown"
    return {"supported": True, "firmware_type": mode}


def detect_alerts(scan: dict[str, Any], baseline: dict[str, Any] | None) -> list[Alert]:
    alerts: list[Alert] = []
    t = now_iso()

    sb = scan.get("secure_boot", {}).get("enabled")
    if sb is False:
        alerts.append(
            Alert("Secure Boot Desativado", "UEFISecureBootEnabled=0", "reg query ... SecureBoot", t, "alto", "Secure Boot desligado reduz a cadeia de confiança do boot.", "Reativar Secure Boot no firmware/UEFI e validar políticas corporativas.")
        )

    bcd = (scan.get("bcd", {}).get("raw", {}).get("stdout") or "").lower()
    risky_flags = ["testsigning yes", "nointegritychecks yes", "debug yes"]
    for flag in risky_flags:
        if flag in bcd:
            alerts.append(
                Alert("BCD Inseguro", f"Flag detectada: {flag}", "bcdedit /enum {current}", t, "crítico", "Configuração BCD enfraquece proteções de integridade.", "Restaurar configuração segura do BCD e investigar alteração.")
            )

    if baseline:
        for key in ["secure_boot", "tpm", "kernel_dma_protection", "hvci", "bcd"]:
            if baseline.get(key) != scan.get(key):
                alerts.append(
                    Alert(
                        "Mudança de Baseline",
                        f"Diferença detectada em {key}",
                        "Comparação JSON baseline vs scan",
                        t,
                        "médio",
                        "Mudança de estado pode ser legítima ou indicar tampering.",
                        "Validar janela de manutenção e origem da alteração.",
                    )
                )

    return alerts


def build_report(scan: dict[str, Any], alerts: list[Alert]) -> dict[str, Any]:
    return {
        "scanner": "Defensive DMA/Firmware/UEFI Scanner",
        "timestamp_utc": now_iso(),
        "host": {"platform": platform.platform(), "node": platform.node()},
        "scan": scan,
        "alerts": [asdict(a) for a in alerts],
        "limitations": [
            "A detecção de DMA/UEFI não é prova absoluta.",
            "O scanner detecta indícios e inconsistências.",
            "Confirmação pode exigir análise presencial, firmware confiável, logs avançados e hardware especializado.",
        ],
    }


def load_json(path: Path) -> dict[str, Any] | None:
    if not path.exists():
        return None
    return json.loads(path.read_text(encoding="utf-8"))


def main() -> int:
    parser = argparse.ArgumentParser(description="Defensive DMA/UEFI scanner")
    parser.add_argument("--baseline", default="baseline_dma_uefi.json")
    parser.add_argument("--report", default="report_dma_uefi.json")
    parser.add_argument("--init-baseline", action="store_true")
    args = parser.parse_args()

    baseline_path = Path(args.baseline)
    report_path = Path(args.report)

    scan = {
        "kernel_dma_protection": collect_kernel_dma_protection(),
        "secure_boot": collect_secure_boot(),
        "boot_mode": collect_boot_mode(),
        "tpm": collect_tpm(),
        "hvci": collect_hvci_device_guard(),
        "device_guard": collect_hvci_device_guard(),
        "bcd": collect_bcd(),
        "drivers": collect_drivers(),
        "external_devices": collect_pcie_usb4(),
        "collected_at": now_iso(),
    }

    if args.init_baseline:
        baseline_payload = {
            "kernel_dma_protection": scan["kernel_dma_protection"],
            "secure_boot": scan["secure_boot"],
            "tpm": scan["tpm"],
            "hvci": scan["hvci"],
            "bcd": scan["bcd"],
            "drivers": scan["drivers"],
            "external_devices": scan["external_devices"],
            "created_at": now_iso(),
        }
        baseline_path.write_text(json.dumps(baseline_payload, indent=2, ensure_ascii=False), encoding="utf-8")

    baseline = load_json(baseline_path)
    alerts = detect_alerts(scan, baseline)
    report = build_report(scan, alerts)
    report_path.write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")
    print(f"Report saved: {report_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
