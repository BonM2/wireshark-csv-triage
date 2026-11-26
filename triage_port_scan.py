import pandas as pd
from pathlib import Path

# Dùng thư mục outputs cạnh file Python và tạo thư mục nếu chưa có.
output_dir = Path(__file__).resolve().parent / "outputs"
output_dir.mkdir(exist_ok=True)

# Đọc mẫu quét cổng và xem 5 dòng đầu. dtype=str giữ các giá trị dưới dạng chuỗi.
df = pd.read_csv(r"D:\wireshark-csv-triage\samples\portscan.csv", dtype=str)
print(df.head())

# Giữ các gói có nhãn TCP trong cột Protocol.
tcp_df = df[df["Protocol"] == "TCP"]
print(tcp_df)

# Đếm cổng đích khác nhau cho từng cặp nguồn → đích trên toàn bộ gói TCP.
# nunique() chỉ đếm một lần nếu cùng một cổng xuất hiện nhiều lần trong nhóm.
port_count = tcp_df.groupby(
    by=["Source", "Destination"]
)["Destination Port"].nunique()

print(port_count)

# Giữ các gói có SYN bật và ACK tắt để quan sát các lần khởi tạo kết nối TCP.
# Toán tử & kiểm tra cả hai cờ trên từng dòng.
syn_df = tcp_df[(tcp_df["TCP SYN"] == "1") & (tcp_df["TCP ACK"] == "0")]
print(syn_df)

# Đặt cửa sổ cố định 30 giây từ giây 13, gần lúc các gói TCP đầu tiên xuất hiện.
start_time = 13
end_time = start_time + 30

# Điều kiện gồm mốc đầu và loại mốc cuối. Time đang được so sánh theo thứ tự chuỗi.
window_df = syn_df[(syn_df["Time"] >= str(start_time)) & (syn_df["Time"] < str(end_time))]

# Đếm lại số cổng đích trong cửa sổ. reset_index() đưa cặp IP ra thành hai cột
# và đặt tên cho cột chứa kết quả đếm là Unique Ports.
port_count = (
    window_df.groupby(["Source", "Destination"])["Destination Port"]
    .nunique()
    .reset_index(name="Unique Ports")
)

# Ghi bảng đếm cổng của mẫu quét cổng ra CSV. index=False bỏ số thứ tự dòng.
# utf-8-sig thêm BOM ở đầu file để đánh dấu mã hóa UTF-8.
report_path = output_dir / "portscan_alerts.csv"
port_count.to_csv(report_path, index=False, encoding="utf-8-sig")

# In đường dẫn báo cáo vừa lưu ra terminal.
print(f"Đã lưu báo cáo tại {report_path}")