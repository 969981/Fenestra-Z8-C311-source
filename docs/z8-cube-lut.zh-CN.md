# Z8 C3.11 Cube LUT

`cube_lut.wlm` 在 Nikon Z 8 C3.11 的 `cold-retry3` 底座上为 JPEG 照片和后屏／EVF 实时取景应用同一个 Cube LUT。支持的 JPEG 拍摄档位为 S、CL 和 CH。画质为「仅RAW」时不套用 LUT：取景和 NEF 内嵌预览都保持原厂效果，RAW+JPEG 和 JPEG 照常调色。切到 C15/C30/C60/C120、自拍或仅RAW 时，取景预览的约 15 MB 工作缓冲和 JPEG 调色的约 190 MB 暂存区都还给相机，回到可调色档位并保持约 1 秒后再重新申请，查表清零后立即恢复调色（用到的颜色在调色时现算），这约 1 秒内新拍的 JPEG 用原厂色彩；此前带着这些缓冲进入 C15 会让快门一直报忙，直到冷启动。SDR 和 HLG 的 HEIF/HIF 照片及附图沿用原厂处理。

默认采用 Route 2，在尼康编码 JPEG 主图和各附图前完成调色。照片由机身单次编码并按原厂流程直接写入所选照片卡的 `A:\DCIM` 或 `B:\DCIM`，沿用原厂回放。拍摄时的照片数据只经过原厂写入流程。Fenestra 可安装在 CFexpress `A:` 或 SD `B:`。一次可跟踪 8 个曝光，最多 7 个视图排队，每个视图最长等待 6 秒。已有曝光的附图优先，同优先级按入队顺序处理。MAIN 曝光期限为 `min(15000, 4000 + 1500 × 队列深度)` 毫秒。

在 **照片拍摄菜单 → Cube LUT → LUT 预览** 中切换「开启」和「关闭」。开启时，后屏和 EVF 显示所选 LUT。关闭后两块屏幕恢复原厂取景，预览停止调色并在显示缓冲退役后释放 15,253,504 字节的图像工作区。JPEG 仍使用所选 LUT。开关随 `FXPHOTO*.CFG` 保存，旧版设置默认开启。

## 关机更换卡包

1. 完全关闭相机，取出启动卡。把旧的 `FENESTRA/lut_preview.wlm` 和先前的 `cube_lut.wlm` 移出目录。若目录内有独立诊断用的 `jpeg_lut.wlm`，也移出。旧包和新包含同名原生组件，版本内容不同时会导致组合失败。
2. 将 `build/z8-lut-route2-20261203/cube_lut.wlm` 复制到启动卡的 `FENESTRA` 目录。已经安装 v0.5.1 Photo Tools 的卡保留原有 `photo_tools.wlm`。这个版本沿用 `cold-retry3`，直接换卡包即可。
3. 将 `.cube` 放在 `FENESTRA` 或其 `LUTS` 分类目录下。装回卡并冷启动。插件列表显示 `cube_lut`。在照片拍摄菜单的 **Cube LUT** 项选择文件，选「无LUT」关闭。

卡包名和插件列表 ID 已从 `lut_preview` 改为 `cube_lut`。原生组件仍为 `jpeg_lut`、`lut_preview` 和 `z8.photo.menu`。构建目录的 `jpeg/jpeg_lut.wlm` 与 `rear/lut_preview.wlm` 供单独诊断。遥测地址和 JPEG 回退条件见 [JPEG 与取景遥测](z8-jpeg-lut-telemetry.md)。

Plan A 的写后处理源码和离线测试保留。构建时加入 `--plan-a` 并指定独立输出目录即可测试该路径。
