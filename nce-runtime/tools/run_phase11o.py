#!/usr/bin/env python3
"""Bootstrap SSL/NVDRV e execução original pelo runner compartilhado."""
import argparse
import datetime as dt
import sys
import subprocess
from pathlib import Path
sys.dont_write_bytecode=True
from run_phase11c6 import HERE, run

if __name__ == '__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--phase',choices=('11o','11p','11q','11r','11s','11t','11u','11v','11w','11x','11y','11z'),default='11o')
    parser.add_argument('--output')
    parser.add_argument('--ndk')
    parser.add_argument('--serial')
    parser.add_argument('--smoke',action='store_true')
    parser.add_argument('--guest-timeout',type=int,default=90)
    parser.add_argument('--capture-seconds',type=int,default=0)
    parser.add_argument('--romfs-asset-run',help='associar leituras anteriores e atuais aos arquivos RomFS autenticados, sem extrair payloads')
    parser.add_argument('--romfs-reference-run',help='conferir hashes das leituras worker de uma execução anterior no host, antes do boot')
    parser.add_argument('--auto-input',action='store_true',help='smoke com confirmação e pulsos HID roteirizados; sem bridge manual')
    parser.add_argument('--live-controls',action='store_true',help='admitir pulsos explícitos pelo arquivo .control da tentativa AutoPad')
    parser.add_argument('--nvn-runtime-probe',action='store_true',help='sondagem ABI NVN original e contexto Vulkan persistente')
    parser.add_argument('--nvn-host-objects',action='store_true',help='experimental: objetos NVN host e consultas verificadas; requer --nvn-runtime-probe')
    parser.add_argument('--nvn-host-commands',action='store_true',help='experimental: registrar listas NVN host; requer --nvn-host-objects')
    parser.add_argument('--nvdrv-only',action='store_true',help='executar o guest sem observadores NVN, mantendo os preflights completos')
    parser.add_argument('--sample-progress',action='store_true',help='amostragem ARM64 após preflight sintético')
    parser.add_argument('--profile-runtime',action='store_true',help='medir etapas de KickoffPb e aquisição VI')
    parser.add_argument('--sdk-regression',action='store_true')
    parser.add_argument('--viewer-uid',type=int)
    parser.add_argument('--start-viewer',action='store_true',help='iniciar e validar receptor Android existente antes do guest')
    parser.add_argument('--shader-probe',action='store_true')
    parser.add_argument('--capture-kickoff-words',type=int,default=0,
                        help='capturar um lote privado com o número de words observado')
    parser.add_argument('--capture-1y-family',action='store_true',help='capturar a submissão rejeitada dentro do envelope 1Y experimental')
    parser.add_argument('--vulkan-draw',action='store_true')
    parser.add_argument('--gpu-single-pass',action='store_true',help='planejar KickoffPb em passagem única com revalidação transacional')
    parser.add_argument('--shader-cache',help='diretório host com shader_pairs.v1 e cache/*.spv autenticados')
    parser.add_argument('--only-negative',action='append',default=[])
    args=parser.parse_args()
    # A abertura original já consome mais de 20 min no POCO. Reservar
    # tempo para a sessão interativa sem afetar os prazos das matrizes.
    interactive_capture = (
        args.phase == '11z' and args.smoke and args.gpu_single_pass
        and args.live_controls and args.capture_seconds > 0
    )
    maximum_guest_timeout = 3600 if interactive_capture else 1800
    if not 1<=args.guest_timeout<=maximum_guest_timeout:
        parser.error(f'--guest-timeout deve estar entre 1 e {maximum_guest_timeout} segundos')
    if args.guest_timeout>600 and not (args.phase=='11z' and args.smoke and args.capture_seconds):
        parser.error('prazo acima de 600 s exige smoke 11z com captura cooperativa')
    if not 0<=args.capture_seconds<args.guest_timeout:
        parser.error('--capture-seconds deve ser menor que --guest-timeout')
    if args.auto_input and (args.phase!='11z' or not args.smoke or not args.capture_seconds or args.only_negative):
        parser.error('--auto-input exige --phase 11z --smoke e captura positiva, sem negativos')
    if args.live_controls and not args.auto_input:
        parser.error('--live-controls exige --auto-input')
    if (args.romfs_reference_run or args.romfs_asset_run) and (args.phase!='11z' or not args.smoke):
        parser.error('--romfs-reference-run/--romfs-asset-run exige --phase 11z --smoke')
    if args.nvn_host_commands and not args.nvn_host_objects:
        parser.error('--nvn-host-commands exige --nvn-host-objects')
    if args.nvdrv_only and not args.nvn_host_commands:
        parser.error('--nvdrv-only exige o preflight completo com --nvn-host-commands')
    if args.nvn_host_objects and not args.nvn_runtime_probe:
        parser.error('--nvn-host-objects exige --nvn-runtime-probe')
    if args.nvn_runtime_probe and not (args.phase=='11z' and args.smoke and args.sample_progress and args.vulkan_draw and args.auto_input):
        parser.error('--nvn-runtime-probe exige smoke 11z, --sample-progress --vulkan-draw --auto-input')
    if args.sample_progress and (args.phase!='11z' or not args.capture_seconds):
        parser.error('--sample-progress exige --phase 11z e --capture-seconds positivo')
    if args.profile_runtime and not (args.phase=='11z' and args.vulkan_draw and args.capture_seconds):
        parser.error('--profile-runtime exige --phase 11z --vulkan-draw e captura positiva')
    if args.start_viewer and args.viewer_uid is not None:
        parser.error('--start-viewer detecta o UID; não combine com --viewer-uid')
    if args.shader_cache and not args.vulkan_draw:
        parser.error('--shader-cache exige --vulkan-draw')
    if args.gpu_single_pass and not (args.phase=='11z' and args.smoke and args.vulkan_draw):
        parser.error('--gpu-single-pass exige smoke 11z com --vulkan-draw')
    if args.capture_kickoff_words and not (
            1<=args.capture_kickoff_words<=0x80000 and args.phase=='11z' and args.smoke and
            args.shader_probe and args.vulkan_draw and args.capture_seconds):
        parser.error('--capture-kickoff-words exige smoke 11z, shader probe, Vulkan e captura positiva')
    if args.capture_1y_family and not (args.phase=='11z' and args.smoke and args.shader_probe and args.vulkan_draw and args.capture_seconds and not args.capture_kickoff_words):
        parser.error('--capture-1y-family exige smoke 11z, shader probe, Vulkan e captura positiva; sem --capture-kickoff-words')
    if args.output is None:
        tag=dt.datetime.now(dt.timezone.utc).strftime('%Y%m%dT%H%M%SZ')
        args.output=str(HERE/'reports'/f'phase{args.phase}'/tag)
    ok=run(args)
    if args.auto_input:
        root=Path(args.output).resolve()
        if root.is_dir():
            report=root/('1u-auto-result.txt' if args.nvn_host_objects else '1t-auto-result.txt' if args.nvn_runtime_probe else '1s-auto-result.txt' if args.romfs_reference_run or args.romfs_asset_run else '1r-auto-result.txt')
            with report.open('w') as stream:
                subprocess.run([sys.executable,'-B',str(HERE/'tools/report_intermediate1r.py'),str(root)],stdout=stream,check=False)
            print('REPORT_FILE='+str(report),flush=True)
    raise SystemExit(not ok)
