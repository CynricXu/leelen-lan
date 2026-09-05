"""Constants for the Leelen LAN integration."""

from datetime import timedelta

DOMAIN = "leelen_lan"

CONF_PHONE = "phone"
CONF_CODE = "code"
CONF_VERIFY_SIGN = "verify_sign"
CONF_GROUP_ID = "group_id"
CONF_GROUP_NAME = "group_name"
CONF_GATEWAY_DID = "gateway_did"
CONF_HOST = "host"
CONF_PORT = "port"
CONF_ACCESS_TOKEN = "access_token"
CONF_REFRESH_TOKEN = "refresh_token"
CONF_ACCOUNT_ID = "account_id"
CONF_CLIENT_ID = "client_id"
CONF_MODEL = "model"
CONF_DEVICES_CACHE = "devices_cache"
CONF_RELOGIN = "relogin"
CONF_REDISCOVER_GATEWAY = "rediscover_gateway"
CONF_GATEWAY_HOST = "gateway_host"

# 固件写死的局域网控制端口
GATEWAY_LAN_PORT = 49853

DEFAULT_DISCOVER_TIMEOUT = 8.0
# 日常靠执行器推送；轮询兜底（已开着的设备不会反复推送，需主动读一次）
UPDATE_INTERVAL = timedelta(seconds=60)
CONF_RESYNC_DEVICES = "resync_devices"

# 自动重发现退避（秒）：避免网关离线时反复全网扫描
REDISCOVER_BACKOFF_SECONDS = (60, 120, 300, 900, 1800)

# 优先接入「执行器/中央模块」；面板控制器不建实体，但要订阅上报
SERVICE_PANEL_AC = 8254
SERVICE_PANEL_FRESH = 8255
SERVICE_PANEL_FLOOR = 8256
SERVICE_CENTRAL_AC = 8259
SERVICE_FRESH_AIR = 8261
SERVICE_FLOOR_HEAT = 8268
SERVICE_TEMP_HUMIDITY = 8272

FIID_AC = 49411
FIID_FRESH = 49412
FIID_FLOOR = 49415
FIID_TEMP = 16641
FIID_HUMIDITY = 16642

# App Profile：空调 mode
AC_MODE_HEAT = 0
AC_MODE_COOL = 1
AC_MODE_FAN = 2
AC_MODE_DRY = 3

# 风速/新风档：0低 1中 2高（设备偶发返回其它值，按未知处理）
SPEED_LOW = 0
SPEED_MID = 1
SPEED_HIGH = 2
