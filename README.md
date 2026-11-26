# Wireshark CSV Triage Tool

CLI Python cho bước triage của SOC Analyst. Công cụ đọc CSV xuất từ Wireshark, in tổng số gói, số gói theo giao thức và tối đa 5 IP nguồn có nhiều gói nhất. Báo cáo CSV lưu các dấu hiệu nghi quét cổng TCP để kiểm tra lại theo số frame.

## Cài đặt và chạy trên Windows

Mở PowerShell tại thư mục repo và dùng Python 3 để tạo môi trường ảo.

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt

python triage.py samples/normal_http.csv --output outputs/normal_alerts.csv
python triage.py samples/portscan.csv --output outputs/portscan_alerts.csv
```

`--output` mặc định là `outputs/alerts.csv`. Công cụ tự tạo thư mục đầu ra. Nếu không có cảnh báo, terminal in `0 cảnh báo` và CSV đầu ra chỉ có hàng tiêu đề.

## CSV đầu vào

Lưu CSV dưới dạng UTF-8, phân cách bằng dấu phẩy và dùng đúng tên cột bên dưới. Mỗi hàng dữ liệu là một gói. Công cụ chấp nhận cột bổ sung.

| Cột | Bắt buộc | Nội dung |
| --- | --- | --- |
| `Time` | Có | Số giây từ đầu capture, dùng dấu chấm cho phần thập phân. |
| `Source` | Có | Địa chỉ nguồn. Dùng IP dạng số để thống kê IP. |
| `Destination` | Có | Địa chỉ đích. Dùng IP dạng số để nhóm theo cặp IP. |
| `Protocol` | Có | Nhãn giao thức hiển thị, ví dụ `TCP`, `HTTP` hoặc `DNS`. |
| `Destination Port` | Có | Cổng đích TCP (`tcp.dstport`) dạng số nguyên từ 0 đến 65535. Có thể để trống cho gói không có cổng TCP. |
| `No.` | Không | Số frame gốc trong capture. |

Trong Wireshark, đặt `View → Time Display Format → Seconds Since First Captured Packet`, thêm trường `tcp.dstport` làm cột `Destination Port`, rồi chọn `File → Export Packet Dissections → As CSV`. [Định dạng thời gian](https://www.wireshark.org/docs/wsug_html_chunked/ChWorkTimeFormatsSection.html) · [Xuất dữ liệu](https://www.wireshark.org/docs/wsug_html_chunked/ChIOExportSection.html)

## Quy tắc phát hiện

1. Giữ các hàng mang nhãn `TCP` có thời gian hợp lệ, địa chỉ nguồn và đích, và cổng đích hợp lệ. Số gói thống kê vẫn tính trên toàn bộ CSV.
2. Nhóm theo cặp có hướng `(Source, Destination)` và sắp xếp từng nhóm theo `Time`. Hai chiều A → B và B → A được xử lý riêng.
3. Dùng hai con trỏ để trượt cửa sổ 30 giây. Cửa sổ bắt đầu tại một gói và bao gồm các gói đến đúng mốc `Time + 30`. Bộ đếm theo cổng thêm hoặc bớt một lượt mỗi khi gói vào hoặc ra khỏi cửa sổ, nên các gói lặp cùng cổng chỉ đóng góp một cổng khác nhau.
4. Ghi `Suspected TCP Port Scan` khi có ít nhất 15 cổng đích khác nhau. Mỗi cặp có tối đa một cảnh báo. Ưu tiên cửa sổ có nhiều cổng nhất, rồi đến cửa sổ bắt đầu sớm nhất khi hòa.

## CSV cảnh báo

| Cột | Nội dung |
| --- | --- |
| `input_file`, `alert` | Tên file CSV đầu vào và tên cảnh báo. |
| `source_ip`, `destination_ip` | Cặp nguồn và đích của cảnh báo. |
| `start_time`, `end_time` | `Time` của gói đầu và gói cuối trong cửa sổ được chọn. |
| `unique_port_count`, `destination_ports` | Số cổng khác nhau và danh sách cổng sắp tăng dần, phân cách bằng dấu phẩy. |
| `sample_frames` | Tối đa 5 số frame từ `No.` theo thứ tự thời gian, phân cách bằng dấu phẩy. Để trống nếu không có số frame. |

## Nguồn và kết quả mẫu

Hai file trong `samples/` là bản sao nguyên vẹn của các CSV được cung cấp trong workspace.

- `samples/normal_http.csv` lấy từ `http.cap`, gồm đủ 43 gói. Kết quả chạy là **0 cảnh báo**. [Wireshark Sample Captures · HTTP](https://wiki.wireshark.org/SampleCaptures#hypertext-transport-protocol-http)
- `samples/portscan.csv` lấy từ `nmap_standard_scan` trong `NMap-Captures.zip`, gồm 2.000 gói TCP và giữ số frame cùng thời gian theo capture. Kết quả chạy là **1 cảnh báo**, từ `192.168.100.103` đến `192.168.100.102`, với **1.000 cổng đích** trong **21,105751 giây**. [Wireshark Sample Captures](https://wiki.wireshark.org/SampleCaptures) · [NMap-Captures.zip](https://wiki.wireshark.org/uploads/__moin_import__/attachments/SampleCaptures/NMap-Captures.zip)
