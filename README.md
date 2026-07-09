# Defensive DMA / Firmware / UEFI Scanner (Windows)

Script defensivo para detectar **indícios** de alterações em boot/firmware/DMA usando apenas fontes documentadas do Windows.

## Uso

```bash
python dma_uefi_defensive_scanner.py --init-baseline
python dma_uefi_defensive_scanner.py
```

## Cobertura implementada

- Kernel DMA Protection (inferência via `Win32_DeviceGuard` quando disponível)
- Secure Boot (registro)
- Modo de boot UEFI/Legacy (`GetFirmwareType`)
- TPM (`Get-Tpm`)
- HVCI / Device Guard (`Win32_DeviceGuard`)
- BCD (`bcdedit /enum {current}`)
- Drivers assinados (`Win32_PnPSignedDriver`)
- Dispositivos conectados PCIe/Thunderbolt/USB4/PNP (`Get-PnpDevice -PresentOnly`)
- Baseline + comparação entre scans
- Relatório com alertas, evidências, risco e recomendações
- Limitações explícitas da detecção

## Observações

- Este scanner **não** realiza bypass/exploit/offensive driver.
- A detecção é heurística e depende de permissões e telemetria disponíveis no host.
