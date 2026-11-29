# Description

The authenticated management RPC method `libcmcollect.set_traffic_config`, exposed through `/rpc`, contains insufficient input validation. By supplying a specially crafted request with missing or invalid parameters, an authenticated attacker may cause the backend RPC handler to crash.

Repeated or concurrent exploitation can repeatedly trigger the crash, potentially resulting in temporary degradation or denial of service of the device management interface.

# Affected Product

● GL-BE9300 / GL-BE3600 / GL-MT6000 / GL-BE10000 / GL-MT3000 / GL-XE3000 / GL-MT3600BE / GL-MT5000 / GL-BE6500 / GL-BE14000 / GL-X3000 / GL-E5800 / GL-SFT1200 / GL-MT2500 / GL-MT2500A / GL-AX1800 / GL-AXT1800 / GL-X2000 / GL-E750 / GL-E750V2 / GL-XE300 / GL-AR300M / GL-MT300N-V2 / GL-X750 / GL-X750V2 / GL-AR300M16 / GL-A1300 / GL-X300B / GL-B3000 / GL-MT1300

# Affected Firmware Version

● GL-BE9300 fixed in 4.10.x

● GL-BE3600 fixed in 4.10.x

● GL-MT6000 fixed in 4.10.x

● GL-BE10000 fixed in 4.9.x

● GL-MT3000 fixed in 4.9.x

● GL-XE3000 fixed in 4.9.x

● GL-MT3600BE fixed in 4.9.x

● GL-MT5000 fixed in 4.9.x

● GL-BE6500 fixed in 4.9.x

● GL-BE14000 fixed in 4.9.x

● GL-X3000 fixed in 4.9.x

● GL-E5800 fixed in 4.9.x

● GL-SFT1200 fixed in 4.8.3

● GL-MT2500 / GL-MT2500A fixed in 4.9.x

● GL-AX1800 fixed in 4.9.x

● GL-AXT1800 fixed in 4.9.x

● GL-X2000 fixed in 4.10.x

● GL-MT3000 (Native OpenWrt) fixed in 4.9.x

● GL-MT6000 (Native OpenWrt) fixed in 4.9.x

● GL-E750 / GL-E750V2 fixed in 4.5.x

● GL-XE300 fixed in 4.5.x

● GL-AR300M fixed in 4.5.x

● GL-MT300N-V2 fixed in 4.5.x

● GL-X750 / GL-X750V2 fixed in 4.5.x

● GL-AR300M16 fixed in 4.5.x

● GL-A1300 fixed in 4.5.x

● GL-X300B fixed in 4.5.x

● GL-B3000 fixed in 4.5.x

● GL-MT1300 fixed in 4.5.x

# Impact

The impact of this vulnerability is relatively limited under normal operating conditions. An attacker would need to send a large volume of requests within a short period of time to exhaust the affected device's resources and trigger a denial-of-service (DoS) condition.

