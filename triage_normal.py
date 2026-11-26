import pandas as pd

df = pd.read_csv(r"D:\wireshark-csv-triage\samples\normal_http.csv", dtype=str)
print(df.head())

tcp_df = df[df["Protocol"] == "TCP"]
print(tcp_df)

port_count = tcp_df.groupby(
    by=["Source", "Destination"]
)["Destination Port"].nunique()

print(port_count)

syn_df = tcp_df[(tcp_df["TCP SYN"] == "1") & (tcp_df["TCP ACK"] == "0")]
print(syn_df)

start_time = 0
end_time = start_time + 30

window_df = syn_df[(syn_df["Time"] >= str(start_time)) & (syn_df["Time"] < str(end_time))]
port_count = (
    window_df.groupby(["Source", "Destination"])["Destination Port"]
    .nunique()
    .reset_index(name="Unique Ports")
)
print(port_count.to_string(index=False))