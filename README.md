# 3uFPSync-iOS

<p align="center">
  <img src="docs/icon.png" width="160" alt="3uFPSync-iOS">
</p>

Tiếng Việt | [English](README.en.md)

> Đây là bản **Việt hoá** fork từ [soci-art/3uFPSync-iOS](https://github.com/soci-art/3uFPSync-iOS). Nghiên cứu giao thức gốc đến từ [khanhduytran0/3uFPSync](https://github.com/khanhduytran0/3uFPSync).

## Ứng dụng này làm được gì

- **Ghép nối không dây**: Trên iOS 27, bạn có thể ghép nối trực tiếp ngay trên điện thoại, mã ghép nối hiện trong ứng dụng và trên Dynamic Island; bạn cũng có thể nhập tệp ghép nối từ xa được tạo trên máy tính.
- **Loopback tích hợp**: Ứng dụng có sẵn đường hầm loopback của riêng mình, nên bạn truy cập được các dịch vụ cục bộ mà không cần cài ứng dụng ngoài như LocalDevVPN hay StikDebug (dùng loopback bên ngoài vẫn được).
- **Cấp quyền 3u**: Chạm cài đặt hoặc "Cấp quyền lại", ứng dụng sẽ tự động đồng bộ cấp quyền với máy chủ 3u và ghi cấp quyền FairPlay của 3u vào điện thoại này, để điện thoại nhận diện các ứng dụng mã hoá bằng 3u mô tả bên dưới. Nếu thiết bị đã được cấp quyền, khi cài các IPA mã hoá bằng 3u khác, ứng dụng tự bỏ qua cấp quyền trực tuyến và cài trực tiếp bằng cấp quyền hiện có của thiết bị; nếu cấp quyền của thiết bị mất hiệu lực, ứng dụng tự cấp quyền lại và thử lại.
- **Cài LocalDevVPN một chạm**: Ứng dụng đóng gói sẵn trình cài LocalDevVPN đã xử lý trước; nếu điện thoại đã cài LocalDevVPN, ứng dụng tự bỏ qua và không cài lại.
- **Cài IPA mã hoá tải bằng 3uTools**: Ở trang "Cài app", chọn IPA mã hoá tải bằng 3uTools, ứng dụng sẽ tự xử lý và cài đặt (với điều kiện SINF của gói mở được bằng chứng thực 3u/c1f2 và định dạng tương thích; upstream mới kiểm thử thực tế mẫu LocalDevVPN, các ứng dụng khác chưa được kiểm chứng từng cái). Bạn có thể chọn nhiều IPA cùng lúc, các IPA đã nhập được ghi nhớ, nhiều IPA đã chọn có thể cài hàng loạt cùng nhau, và IPA cũng có thể nhập bằng cách chia sẻ từ ứng dụng khác hoặc mở bằng ứng dụng khác.
- **Phát hiện trạng thái đường hầm**: Phần trên của trang Cài app cho biết hiện có đường hầm khả dụng hay không. Cả loopback tích hợp lẫn loopback bên ngoài như LocalDevVPN đều được tính; không giới hạn ở loopback tích hợp.
- **Nhiều ngôn ngữ**: Mặc định ứng dụng theo ngôn ngữ hệ thống. Bạn cũng có thể tự chọn Tiếng Việt / 简体中文 / 繁體中文 / English / 日本語 / 한국어 / Español / العربية trong "Cài đặt → Ngôn ngữ".

## IPA nào cài được và IPA nào không

**Cài được:**
- **IPA mã hoá tải từ 3uTools** (gói chứa `SC_Info/*.sinf`, và `priv` mở được bằng chứng thực c1f2 của 3u, với định dạng SINF tương thích bố cục tiêu chuẩn). Khi đã chọn, ứng dụng tự xử lý và cài đặt.
- LocalDevVPN đóng gói sẵn (đã xử lý trước, đồng thời là mẫu đã được upstream kiểm chứng).

> Lưu ý: Upstream 3uFPSync chỉ phát hành và kiểm thử một mẫu đã cá nhân hoá lại là LocalDevVPN, và không có công cụ đóng gói lại đa dụng; chúng tôi triển khai xử lý tự động theo cùng phương pháp. Các ứng dụng khác nhau có thể có phiên bản SINF và cấu trúc extension khác nhau. Nếu gặp gói không tương thích, ứng dụng sẽ báo vấn đề và từ chối cài, nên không thể đảm bảo "mọi gói 3uTools đều luôn thành công".

**Không cài được:**
- IPA mã hoá gốc bạn tải từ App Store bằng Apple ID của chính mình — nó được mã hoá bằng khoá tài khoản của bạn, ứng dụng của chúng tôi không mở được, và ứng dụng sẽ báo "SINF của IPA này không được mã hoá bằng chứng thực c1f2".
- IPA đã giải mã và không có `SC_Info/*.sinf`.
- Ứng dụng quá cũ hoặc không tương thích với điện thoại này (có thể cài được nhưng không mở được).

**Vì sao?** Khoá (mục keybag) được ghi vào điện thoại bằng cấp quyền 3u tương ứng với chứng thực c1f2. Chỉ gói mã hoá bằng c1f2 mới được ứng dụng chuyển thành định dạng khớp với khoá này; gói mã hoá bằng khoá tài khoản khác không có khoá gốc nên không chuyển được.

## Cách dùng

1. Mở 3uFPSync-iOS và hoàn tất ghép nối trong "Cài đặt" (trên iOS 27, khuyến nghị ghép nối không dây).
2. Ở trang "Cài app", bật "Loopback tích hợp" (nếu bạn đã dùng ứng dụng loopback bên ngoài, bạn có thể dùng trực tiếp loopback bên ngoài).
3. Để cài LocalDevVPN, chạm "Cài LocalDevVPN"; để cài các IPA mã hoá bằng 3u khác, chạm "Chọn tệp IPA" (hỗ trợ chọn nhiều, và bạn cũng có thể chia sẻ IPA từ ứng dụng khác vào), đánh dấu các IPA muốn cài trong danh sách đã nhập, rồi chạm "Cài IPA"; nhiều IPA sẽ được cài lần lượt theo hàng loạt.
4. Trong lúc cài, bạn theo dõi được tiến độ từng giai đoạn; nếu thất bại, lý do cụ thể sẽ hiện ra, và nhật ký nằm ở "Cài đặt → Nhật ký cài đặt".

## Cấp quyền có giữ được lâu không?

- Một khi đã ghi, cấp quyền **không mất khi khởi động lại thông thường, cập nhật hệ thống, hay gỡ rồi cài lại ứng dụng**.
- Chỉ **xoá điện thoại, khôi phục cài đặt gốc, hoặc khôi phục bản sao lưu hệ thống** mới xoá cấp quyền; sau đó vào "Cài đặt → Cấp quyền thiết bị → Cấp quyền lại" và chạm một lần.
- "Cài đặt → Cấp quyền thiết bị" cũng hiện trạng thái cấp quyền hiện tại và thời gian cấp quyền lần cuối.

## Giới hạn đã biết

- Cài đặt cần **bản ghi ghép nối từ xa** (ghép nối không dây hoặc tệp ghép nối từ xa đã nhập); tệp ghép nối lockdown truyền thống chỉ dùng để đọc thông tin, không hoàn tất được cài đặt.
- Chỉ hỗ trợ IPA mã hoá mà `priv` **mở được bằng chứng thực c1f2** và định dạng SINF tương thích; các gói thông thường tải từ 3uTools thuộc loại này, nhưng phiên bản/cấu trúc SINF có thể khác nhau giữa các ứng dụng và chưa được kiểm chứng từng cái. Gói gốc từ Apple ID của chính bạn, gói đã giải mã, và gói có định dạng SINF đặc biệt hoặc không đọc được đều không dùng được.
- Dịch vụ 3u (`a2-s.3u.com`) phải khả dụng, và thiết bị phải đã được cấp quyền.
- Lần đầu bật loopback tích hợp, bạn phải cho phép cấu hình VPN trong hộp thoại hệ thống; khi ký lại IPA, bạn phải kèm các entitlements mô tả bên dưới.
- Nếu VPN loopback tích hợp đang chạy trên điện thoại trong lúc cài đặt, hãy tắt nó trước khi cài phiên bản ứng dụng mới.

## Lưu ý ký ứng dụng

CI build IPA **chưa ký**. Khi ký lại, bạn phải chèn:

- Ứng dụng chính `FPSync.app`: `Support/FPSync.entitlements`
- Extension loopback `PlugIns/FPSyncTunnel.appex`: `Support/FPSyncTunnel.entitlements` (cùng Team ID / provisioning profile với ứng dụng chính)
- Extension chia sẻ `PlugIns/FPSyncShare.appex`: `Support/FPSyncShare.entitlements` (cần App Group `group.com.sociart.fpsync`, và provisioning profile cũng phải gồm App Group này)

Loopback tích hợp cần entitlements `com.apple.developer.networking.networkextension` (packet-tunnel-provider) và `com.apple.developer.networking.vpn.api` (allow-vpn) trong chữ ký; nếu chữ ký thiếu các entitlements này, hãy tắt loopback tích hợp và dùng loopback bên ngoài thay thế. Ứng dụng chính và extension chia sẻ dùng App Group để chia sẻ IPA đã nhập; nếu provisioning profile không gồm App Group, extension sẽ chuyển IPA qua clipboard và URL scheme để ứng dụng chính tự nhập, còn chọn IPA trực tiếp trong ứng dụng vẫn dùng được như thường.

## Cấu trúc thư mục

- `FPSync/`: quy trình cài đặt và giao diện
- `FPSync/IPA/`: ghi lại SINF và ghi lại ZIP bên trong IPA
- `Shared/`: giao thức và mô hình dùng chung
- `FPSyncTunnel/`: extension loopback tích hợp
- `FPSyncShare/`: extension chia sẻ để nhập IPA được chia sẻ từ ứng dụng khác
- `FPSyncWidgets/`: extension Dynamic Island cho mã PIN ghép nối không dây
- `Tests/ProtocolTests/`, `Tests/IPATests/`: kiểm thử giao thức và xử lý IPA
- `Resources/`: `LocalDevVPN_1.3.0.c1f2.ipa` đóng gói sẵn

## Build

GitHub Actions được ghim ở Xcode 27. Nó chạy kiểm thử giao thức và kiểm thử IPA trước, rồi build IPA chưa ký và tải lên dạng artifact; không phát hành release nào. Project Xcode được tạo từ `project.yml` bằng XcodeGen 2.49.1.

Giao tiếp thiết bị ở tầng dưới dùng FFI từ [jkcoxson/idevice](https://github.com/jkcoxson/idevice) (MIT); định dạng SINF tham khảo [fairplay-decrypt](https://github.com/EthanArbuckle/fairplay-decrypt) và [fairplay-scinfo](https://github.com/vnc0/fairplay-scinfo).

## Cảm ơn

Nghiên cứu giao thức đến từ [khanhduytran0/3uFPSync](https://github.com/khanhduytran0/3uFPSync) (MIT); IPA LocalDevVPN đóng gói sẵn đến từ repo đó. Bản Việt hoá này fork từ [soci-art/3uFPSync-iOS](https://github.com/soci-art/3uFPSync-iOS).

## Giấy phép

MIT. Xem [LICENSE](LICENSE).
