"""Config flow: 短信登录 → 选房屋 → 自动发现网关。"""

from __future__ import annotations

import logging
from typing import Any

import voluptuous as vol

from homeassistant import config_entries
from homeassistant.components.persistent_notification import (
    async_create as async_create_notification,
)
from homeassistant.const import CONF_HOST, CONF_PORT
from homeassistant.core import HomeAssistant, callback
from homeassistant.data_entry_flow import FlowResult
from homeassistant.exceptions import HomeAssistantError
import homeassistant.helpers.config_validation as cv

from .const import (
    CONF_ACCESS_TOKEN,
    CONF_ACCOUNT_ID,
    CONF_CLIENT_ID,
    CONF_CODE,
    CONF_DEVICES_CACHE,
    CONF_GATEWAY_DID,
    CONF_GATEWAY_HOST,
    CONF_GROUP_ID,
    CONF_GROUP_NAME,
    CONF_MODEL,
    CONF_PHONE,
    CONF_REFRESH_TOKEN,
    CONF_REDISCOVER_GATEWAY,
    CONF_RELOGIN,
    CONF_RESYNC_DEVICES,
    DOMAIN,
    DEFAULT_DISCOVER_TIMEOUT,
    GATEWAY_LAN_PORT,
)
from .coordinator import LeelenLanCoordinator
from .pyleelen import AuthClient, LeelenLanClient
from .pyleelen.cloud import CloudClient
from .pyleelen.discover import (
    discover_gateways,
    gateway_candidates_from_physics,
    gateway_candidates_from_topology,
)

_LOGGER = logging.getLogger(__name__)

STEP_PHONE = vol.Schema({vol.Required(CONF_PHONE): cv.string})
STEP_CODE = vol.Schema({vol.Required(CONF_CODE): cv.string})


class CannotConnect(HomeAssistantError):
    """Cannot connect to gateway."""


class InvalidAuth(HomeAssistantError):
    """Invalid authentication."""


async def _async_test_gateway(
    hass: HomeAssistant, host: str, port: int, did: str, group_id: str
) -> None:
    def _test() -> None:
        client = LeelenLanClient(
            host, int(port), did, str(group_id), quiet=True
        )
        try:
            client.connect()
            client.handshake()
        finally:
            client.close()

    await hass.async_add_executor_job(_test)


async def _async_fetch_devices(
    hass: HomeAssistant, token: str, gateway_did: str
) -> list[dict[str, Any]]:
    def _fetch() -> list[dict[str, Any]]:
        return CloudClient(token).get_devices(gateway_did=gateway_did)

    return await hass.async_add_executor_job(_fetch)


class ConfigFlow(config_entries.ConfigFlow, domain=DOMAIN):
    """Handle a config flow for Leelen LAN."""

    VERSION = 1

    @staticmethod
    @callback
    def async_get_options_flow(
        config_entry: config_entries.ConfigEntry,
    ) -> config_entries.OptionsFlow:
        return OptionsFlowHandler()

    def __init__(self) -> None:
        self._phone: str | None = None
        self._verify_sign: str | None = None
        self._auth = AuthClient()
        self._homes: list[dict[str, Any]] = []
        self._gateways: list[dict[str, Any]] = []
        self._group_id: str | None = None
        self._group_name: str | None = None
        self._access_token: str | None = None
        self._refresh_token: str | None = None
        self._account_id: Any = None
        self._client_id: str | None = None

    async def async_step_user(
        self, user_input: dict[str, Any] | None = None
    ) -> FlowResult:
        errors: dict[str, str] = {}
        if user_input is not None:
            phone = user_input[CONF_PHONE].strip()
            self._phone = phone
            try:

                def _send() -> str:
                    self._auth.ensure_rsa_public_key()
                    return self._auth.send_login_sms(phone)

                self._verify_sign = await self.hass.async_add_executor_job(_send)
            except Exception as err:  # noqa: BLE001
                _LOGGER.exception("send sms failed: %s", err)
                errors["base"] = "sms_failed"
            else:
                return await self.async_step_code()

        return self.async_show_form(
            step_id="user",
            data_schema=STEP_PHONE,
            errors=errors,
        )

    async def async_step_code(
        self, user_input: dict[str, Any] | None = None
    ) -> FlowResult:
        errors: dict[str, str] = {}
        if user_input is not None:
            code = user_input[CONF_CODE].strip()
            assert self._phone and self._verify_sign
            try:

                def _login() -> Any:
                    return self._auth.login_with_sms(
                        self._phone, code, self._verify_sign
                    )

                bundle = await self.hass.async_add_executor_job(_login)
                self._access_token = bundle.access_token
                self._refresh_token = bundle.refresh_token
                self._account_id = bundle.account_id
                self._client_id = bundle.client_id

                def _homes() -> list[dict[str, Any]]:
                    return self._auth.get_homes()

                self._homes = await self.hass.async_add_executor_job(_homes)
            except Exception as err:  # noqa: BLE001
                _LOGGER.exception("sms login failed: %s", err)
                errors["base"] = "login_failed"
            else:
                if not self._homes:
                    errors["base"] = "no_homes"
                else:
                    return await self.async_step_home()

        return self.async_show_form(
            step_id="code",
            data_schema=STEP_CODE,
            errors=errors,
            description_placeholders={"phone": self._phone or ""},
        )

    async def async_step_home(
        self, user_input: dict[str, Any] | None = None
    ) -> FlowResult:
        errors: dict[str, str] = {}
        options = {
            str(h.get("groupId")): f"{h.get('groupName') or h.get('address') or h.get('groupId')} ({h.get('groupId')})"
            for h in self._homes
            if h.get("groupId") is not None
        }
        if user_input is not None:
            self._group_id = str(user_input[CONF_GROUP_ID])
            self._group_name = next(
                (
                    str(h.get("groupName") or h.get("address") or self._group_id)
                    for h in self._homes
                    if str(h.get("groupId")) == self._group_id
                ),
                self._group_id,
            )
            try:
                self._gateways = await self.hass.async_add_executor_job(
                    self._discover_all
                )
                _LOGGER.info(
                    "leelen discover found %s gateway(s): %s",
                    len(self._gateways),
                    [
                        f"{g.get('did')}@{g.get('host')}:{g.get('port')}({g.get('source')})"
                        for g in self._gateways
                    ],
                )
            except Exception as err:  # noqa: BLE001
                _LOGGER.exception("discover failed: %s", err)
                self._gateways = []
            if not self._gateways:
                errors["base"] = "no_gateway"
            else:
                return await self.async_step_gateway()

        return self.async_show_form(
            step_id="home",
            data_schema=vol.Schema(
                {vol.Required(CONF_GROUP_ID): vol.In(options)}
            ),
            errors=errors,
        )

    def _discover_all(self) -> list[dict[str, Any]]:
        assert self._group_id and self._access_token
        cloud = CloudClient(self._access_token)
        candidates: list[dict[str, Any]] = []

        try:
            physics = cloud.get_physics_device_list(self._group_id)
            candidates.extend(gateway_candidates_from_physics(physics))
        except Exception as err:  # noqa: BLE001
            _LOGGER.warning("getPhysicsDeviceList failed: %s", err)

        try:
            topo = cloud.get_gateway_topology(self._group_id)
            candidates.extend(gateway_candidates_from_topology(topo))
        except Exception as err:  # noqa: BLE001
            _LOGGER.debug("getGatewayTopology failed: %s", err)

        by_did: dict[str, dict[str, Any]] = {}
        for c in candidates:
            did = c["did"]
            prev = by_did.get(did)
            if prev is None or (c.get("name") and not prev.get("name")):
                by_did[did] = c
            elif c.get("host") and not prev.get("host"):
                prev["host"] = c["host"]
        candidates = list(by_did.values())
        _LOGGER.info(
            "cloud gateway candidates: %s",
            [f"{c['did']}({c.get('name')})" for c in candidates],
        )

        return discover_gateways(
            self._group_id,
            candidates,
            mdns_timeout=DEFAULT_DISCOVER_TIMEOUT,
            allow_scan=True,
        )

    async def async_step_gateway(
        self, user_input: dict[str, Any] | None = None
    ) -> FlowResult:
        errors: dict[str, str] = {}
        gw_options = {
            g["did"]: (
                f"{g.get('name') or g['did']} @ {g['host']}:{g['port']}"
                + (f" ({g['model']})" if g.get("model") else "")
            )
            for g in self._gateways
        }

        if user_input is not None:
            selected = user_input.get(CONF_GATEWAY_DID)
            if selected and selected in {g["did"] for g in self._gateways}:
                gw = next(g for g in self._gateways if g["did"] == selected)
                host = gw["host"]
                port = int(gw["port"])
                did = gw["did"]
                model = gw.get("model") or ""
            else:
                errors["base"] = "gateway_required"
                host = did = model = ""
                port = 0

            if not errors:
                assert self._group_id and self._access_token
                try:
                    await _async_test_gateway(
                        self.hass, host, port, did, self._group_id
                    )
                    devices = await _async_fetch_devices(
                        self.hass, self._access_token, did
                    )
                except Exception as err:  # noqa: BLE001
                    _LOGGER.exception("gateway handshake/devices failed: %s", err)
                    errors["base"] = "cannot_connect"
                else:
                    await self.async_set_unique_id(f"{self._group_id}_{did}")
                    self._abort_if_unique_id_configured()
                    return self.async_create_entry(
                        title=f"{self._group_name} / {did[-6:]}",
                        data={
                            CONF_PHONE: self._phone,
                            CONF_ACCESS_TOKEN: self._access_token,
                            CONF_REFRESH_TOKEN: self._refresh_token,
                            CONF_ACCOUNT_ID: self._account_id,
                            CONF_CLIENT_ID: self._client_id,
                            CONF_GROUP_ID: self._group_id,
                            CONF_GROUP_NAME: self._group_name,
                            CONF_GATEWAY_DID: did,
                            CONF_HOST: host,
                            CONF_PORT: port,
                            CONF_MODEL: model,
                            CONF_DEVICES_CACHE: devices,
                        },
                    )

        return self.async_show_form(
            step_id="gateway",
            data_schema=vol.Schema(
                {
                    vol.Required(
                        CONF_GATEWAY_DID, default=next(iter(gw_options))
                    ): vol.In(gw_options)
                }
            ),
            errors=errors,
            description_placeholders={
                "count": str(len(self._gateways)),
            },
        )


class OptionsFlowHandler(config_entries.OptionsFlow):
    """选项：同步设备列表 / 重新发现网关 / 重新登录。"""

    def __init__(self) -> None:
        self._auth = AuthClient()
        self._verify_sign: str | None = None
        self._phone: str | None = None

    def _get_or_make_coordinator(self) -> LeelenLanCoordinator:
        """集成未就绪时 hass.data 里没有 coordinator，仍允许手动改 IP / 重发现。"""
        data = self.hass.data.get(DOMAIN, {}).get(self.config_entry.entry_id)
        if data and "coordinator" in data:
            return data["coordinator"]
        _LOGGER.info(
            "options: no live coordinator (entry not ready); using ephemeral one"
        )
        return LeelenLanCoordinator(self.hass, self.config_entry)

    async def async_step_init(
        self, user_input: dict[str, Any] | None = None
    ) -> FlowResult:
        errors: dict[str, str] = {}
        current_host = str(self.config_entry.data.get(CONF_HOST) or "")

        if user_input is not None:
            if user_input.get(CONF_RELOGIN):
                return await self.async_step_relogin()

            manual_host = str(user_input.get(CONF_GATEWAY_HOST) or "").strip()
            # 已知新 IP：直接写回并 reload（初始化失败时「重新发现」以前会假失败）
            if manual_host and manual_host != current_host:
                new_data = {
                    **dict(self.config_entry.data),
                    CONF_HOST: manual_host,
                    CONF_PORT: GATEWAY_LAN_PORT,
                }
                self.hass.config_entries.async_update_entry(
                    self.config_entry, data=new_data
                )
                async_create_notification(
                    self.hass,
                    f"网关地址已更新为 {manual_host}:{GATEWAY_LAN_PORT}，正在重新加载集成。",
                    title="Leelen LAN",
                    notification_id=(
                        f"leelen_lan_rediscover_{self.config_entry.entry_id}"
                    ),
                )
                await self.hass.config_entries.async_reload(
                    self.config_entry.entry_id
                )
                return self.async_create_entry(title="", data={})

            if user_input.get(CONF_REDISCOVER_GATEWAY):
                ephemeral = False
                coordinator: LeelenLanCoordinator | None = None
                try:
                    data = self.hass.data.get(DOMAIN, {}).get(
                        self.config_entry.entry_id
                    )
                    ephemeral = not (data and "coordinator" in data)
                    coordinator = self._get_or_make_coordinator()
                    hints = [manual_host] if manual_host else None
                    result = await coordinator.async_rediscover_gateway(
                        hint_hosts=hints
                    )
                    if result.get("ok"):
                        hostport = f"{result.get('host')}:{result.get('port')}"
                        if result.get("pending"):
                            tip = (
                                f"网关地址已更新为 {hostport}。"
                                "当前瞬时连接被网关断开，心跳会自动重连。"
                            )
                        elif result.get("changed"):
                            tip = f"网关已连接：{hostport}（地址已更新）"
                        elif result.get("reason") in ("unchanged", "session_kept"):
                            tip = f"网关正常：{hostport}（无需更新）"
                        else:
                            tip = f"网关已连接：{hostport}"
                        async_create_notification(
                            self.hass,
                            tip,
                            title="Leelen LAN",
                            notification_id=(
                                f"leelen_lan_rediscover_{self.config_entry.entry_id}"
                            ),
                        )
                        if ephemeral or result.get("changed") or result.get("pending"):
                            await self.hass.config_entries.async_reload(
                                self.config_entry.entry_id
                            )
                        return self.async_create_entry(title="", data={})
                    reason = result.get("reason") or "not_found"
                    if reason == "connect_failed":
                        errors["base"] = "rediscover_connect_failed"
                        tip = (
                            f"已找到网关 {result.get('host')}:{result.get('port')}，"
                            "但连接失败，请稍后重试。"
                        )
                    else:
                        errors["base"] = "rediscover_failed"
                        tip = (
                            "未在局域网找到网关（需 TCP 49853 可达且 DID 匹配）。"
                            "可在上方直接填写新 IP（如 192.168.50.69）后提交；"
                            "或确认 HA 容器与网关同一网段后重试扫描。"
                        )
                    async_create_notification(
                        self.hass,
                        tip,
                        title="Leelen LAN",
                        notification_id=(
                            f"leelen_lan_rediscover_{self.config_entry.entry_id}"
                        ),
                    )
                except Exception:  # noqa: BLE001
                    _LOGGER.exception("manual rediscover failed")
                    errors["base"] = "rediscover_failed"
                    async_create_notification(
                        self.hass,
                        "重新发现网关时出错，请查看日志。",
                        title="Leelen LAN",
                        notification_id=(
                            f"leelen_lan_rediscover_{self.config_entry.entry_id}"
                        ),
                    )
                finally:
                    if ephemeral and coordinator is not None:
                        try:
                            await self.hass.async_add_executor_job(
                                coordinator.close
                            )
                        except Exception:  # noqa: BLE001
                            pass
            elif user_input.get(CONF_RESYNC_DEVICES):
                try:
                    data = self.hass.data.get(DOMAIN, {}).get(
                        self.config_entry.entry_id
                    )
                    if not data or "coordinator" not in data:
                        errors["base"] = "sync_failed"
                    else:
                        stats = await data["coordinator"].async_manual_sync()
                        async_create_notification(
                            self.hass,
                            (
                                f"设备同步完成：云端 {stats.get('cloud', 0)} 个逻辑服务，"
                                f"新增 {stats.get('added', 0)} 个，"
                                f"已不在云端（保留实体/不可用）{stats.get('missing', 0)} 个。"
                                "已有实体未删除重建。"
                            ),
                            title="Leelen LAN",
                            notification_id=f"leelen_lan_sync_{self.config_entry.entry_id}",
                        )
                        return self.async_create_entry(title="", data={})
                except Exception:  # noqa: BLE001
                    _LOGGER.exception("manual sync failed")
                    errors["base"] = "sync_failed"
            else:
                return self.async_create_entry(title="", data={})

        return self.async_show_form(
            step_id="init",
            data_schema=vol.Schema(
                {
                    vol.Optional(CONF_GATEWAY_HOST, default=current_host): cv.string,
                    vol.Optional(CONF_RESYNC_DEVICES, default=False): bool,
                    vol.Optional(CONF_REDISCOVER_GATEWAY, default=False): bool,
                    vol.Optional(CONF_RELOGIN, default=False): bool,
                }
            ),
            errors=errors,
        )

    async def async_step_relogin(
        self, user_input: dict[str, Any] | None = None
    ) -> FlowResult:
        errors: dict[str, str] = {}
        default_phone = str(self.config_entry.data.get(CONF_PHONE) or "")

        if user_input is not None:
            phone = user_input[CONF_PHONE].strip()
            self._phone = phone
            try:

                def _send() -> str:
                    self._auth.ensure_rsa_public_key()
                    return self._auth.send_login_sms(phone)

                self._verify_sign = await self.hass.async_add_executor_job(_send)
            except Exception as err:  # noqa: BLE001
                _LOGGER.exception("relogin sms failed: %s", err)
                errors["base"] = "sms_failed"
            else:
                return await self.async_step_relogin_code()

        return self.async_show_form(
            step_id="relogin",
            data_schema=vol.Schema(
                {
                    vol.Required(CONF_PHONE, default=default_phone): cv.string,
                }
            ),
            errors=errors,
        )

    async def async_step_relogin_code(
        self, user_input: dict[str, Any] | None = None
    ) -> FlowResult:
        errors: dict[str, str] = {}
        if user_input is not None:
            code = user_input[CONF_CODE].strip()
            assert self._phone and self._verify_sign
            try:

                def _login() -> Any:
                    return self._auth.login_with_sms(
                        self._phone, code, self._verify_sign
                    )

                bundle = await self.hass.async_add_executor_job(_login)
            except Exception as err:  # noqa: BLE001
                _LOGGER.exception("relogin failed: %s", err)
                errors["base"] = "login_failed"
            else:
                self.hass.config_entries.async_update_entry(
                    self.config_entry,
                    data={
                        **self.config_entry.data,
                        CONF_PHONE: self._phone,
                        CONF_ACCESS_TOKEN: bundle.access_token,
                        CONF_REFRESH_TOKEN: bundle.refresh_token,
                        CONF_ACCOUNT_ID: bundle.account_id,
                        CONF_CLIENT_ID: bundle.client_id,
                    },
                )
                async_create_notification(
                    self.hass,
                    "账号已重新登录，token 已更新。可再执行「同步设备列表」。",
                    title="Leelen LAN",
                    notification_id=f"leelen_lan_relogin_{self.config_entry.entry_id}",
                )
                return self.async_create_entry(title="", data={})

        return self.async_show_form(
            step_id="relogin_code",
            data_schema=STEP_CODE,
            errors=errors,
            description_placeholders={"phone": self._phone or ""},
        )
