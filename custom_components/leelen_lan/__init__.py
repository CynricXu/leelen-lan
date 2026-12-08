"""The Leelen LAN Home Assistant integration."""

from __future__ import annotations

import logging

from homeassistant.config_entries import ConfigEntry
from homeassistant.const import Platform
from homeassistant.core import HomeAssistant
from homeassistant.exceptions import ConfigEntryNotReady
from homeassistant.helpers import device_registry as dr

from .const import (
    CONF_GATEWAY_DID,
    CONF_GROUP_NAME,
    CONF_HOST,
    CONF_MODEL,
    CONF_PORT,
    DOMAIN,
)
from .coordinator import LeelenLanCoordinator

_LOGGER = logging.getLogger(__name__)

PLATFORMS: list[Platform] = [
    Platform.CLIMATE,
    Platform.FAN,
    Platform.SENSOR,
]


async def async_setup_entry(hass: HomeAssistant, entry: ConfigEntry) -> bool:
    """Set up Leelen LAN from a config entry."""
    _LOGGER.info(
        "Leelen LAN setup start: %s:%s (local device cache)",
        entry.data.get(CONF_HOST),
        entry.data.get(CONF_PORT),
    )
    hass.data.setdefault(DOMAIN, {})
    coordinator = LeelenLanCoordinator(hass, entry)

    try:
        await coordinator.async_config_load_devices()
        _LOGGER.info("Leelen LAN devices loaded: %s", len(coordinator.entities))
        await coordinator.async_setup_session()
    except Exception as err:
        # DHCP 换 IP 时旧地址会 Host is unreachable：启动时尝试一次按 DID 重发现
        _LOGGER.warning("Leelen LAN setup session failed (%s); trying rediscover", err)
        try:
            result = await coordinator.async_rediscover_gateway()
            if result.get("ok") and (
                result.get("changed") or result.get("pending") or result.get("reason") == "connected"
            ):
                await coordinator.async_setup_session()
            else:
                raise err
        except Exception as err2:
            await hass.async_add_executor_job(coordinator.close)
            raise ConfigEntryNotReady(f"初始化失败: {err2}") from err2

    if not coordinator.entities:
        await hass.async_add_executor_job(coordinator.close)
        raise ConfigEntryNotReady(
            "本地无可用设备（中央空调/新风/地暖/温湿度），请在选项中同步设备列表"
        )

    await coordinator.async_config_entry_first_refresh()

    registry = dr.async_get(hass)
    registry.async_get_or_create(
        config_entry_id=entry.entry_id,
        identifiers={(DOMAIN, entry.data[CONF_GATEWAY_DID])},
        manufacturer="Leelen",
        name=f"{entry.data.get(CONF_GROUP_NAME) or 'Leelen'} 网关",
        model=entry.data.get(CONF_MODEL) or None,
        configuration_url=None,
    )

    hass.data[DOMAIN][entry.entry_id] = {
        "coordinator": coordinator,
        "entry": entry,
    }
    await hass.config_entries.async_forward_entry_setups(entry, PLATFORMS)
    _LOGGER.info(
        "Leelen LAN ready (push): %s entities via %s:%s",
        len(coordinator.entities),
        entry.data.get(CONF_HOST),
        entry.data.get(CONF_PORT),
    )
    return True


async def async_unload_entry(hass: HomeAssistant, entry: ConfigEntry) -> bool:
    """Unload a config entry."""
    unload_ok = await hass.config_entries.async_unload_platforms(entry, PLATFORMS)
    data = hass.data.get(DOMAIN, {}).pop(entry.entry_id, None)
    if data and data.get("coordinator"):
        await hass.async_add_executor_job(data["coordinator"].close)
    return unload_ok
