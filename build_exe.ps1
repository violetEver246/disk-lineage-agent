# 本地一键打包 Windows 免安装版 DiskLineageAgent.exe
# 用法：在项目根目录运行 .\build_exe.ps1
$ErrorActionPreference = "Stop"

Write-Host "正在使用 uv / PyInstaller 打包 DiskLineageAgent.exe..."
uv run --with pyinstaller pyinstaller --noconfirm --clean --onefile `
  --name DiskLineageAgent `
  --add-data "src/static;src/static" `
  main.py

Write-Host "`n打包完成！可执行文件位于: dist\DiskLineageAgent.exe（双击即可直接打开图形控制台，无需安装 Python）"
