# Nikon Z 8 C3.11 插件整合包 · 2026-12-04

适用于已安装 Fenestra cold-retry3 底座的机身。整合包包含八个 WLM。相较于 11 月 28 日版，本次只更新 Cube LUT（Route 2 fix3）。Photo Tools、Framing、ProRes、H.265、Log Colour、Card WAV 和 Portrait Video 均沿用 11 月 28 日发布文件，保留当时的裁切关机修复。

在「照片拍摄菜单 → Cube LUT → LUT 预览」中可以单独关闭后屏和 EVF 的 LUT 预览。关闭后仍可用所选 LUT 拍摄 JPEG。在支持的档位，机身在 JPEG 主图和附图编码前应用调色，随后按原厂流程写入所选照片卡。

## 安装

- 已使用 11 月 28 日整合包时，正常关机并等待写卡灯熄灭，只需用本版文件覆盖启动卡上的 FENESTRA/cube_lut.wlm，装回卡再开机。
- 完整安装时，先备份卡上的 FENESTRA 目录，再将 ZIP 内 FENESTRA 目录中的八个 WLM 复制到卡上同名目录。保留自己的 LUT、配置和自定义声音。旧的独立 lut_preview.wlm 和 jpeg_lut.wlm 请移出该目录。此前主动停用的插件可继续保留 .wlm.disabled 后缀，每个插件只留一份。
- 本包仅更新启动卡插件，适用底座无需重刷。

## 验证

八包已通过离线冷启动扫描、组合及封存测试，生产 C 实现与 Python 生成的组合结果逐字节一致。本次 fix3 尚未实机验证。ZIP 内附逐文件 SHA-256，Release 另附 ZIP 与独立文件的校验清单。
