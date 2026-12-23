"""中央空调 / 地暖 climate 实体。"""

from __future__ import annotations

from typing import Any, Optional

from homeassistant.components.climate import (
    ClimateEntity,
    ClimateEntityFeature,
    HVACAction,
    HVACMode,
)
from homeassistant.config_entries import ConfigEntry
from homeassistant.const import ATTR_TEMPERATURE, UnitOfTemperature
from homeassistant.core import HomeAssistant
from homeassistant.helpers.entity_platform import AddEntitiesCallback
from homeassistant.helpers.update_coordinator import CoordinatorEntity

from .const import (
    AC_MODE_COOL,
    AC_MODE_DRY,
    AC_MODE_FAN,
    AC_MODE_HEAT,
    DOMAIN,
    FIID_AC,
    FIID_FLOOR,
    FIID_TEMP,
    SPEED_HIGH,
    SPEED_LOW,
    SPEED_MID,
)
from .coordinator import LeelenLanCoordinator, LogicEntity

FAN_MODES = ["low", "medium", "high"]
_HA_TO_AC_MODE = {
    HVACMode.HEAT: AC_MODE_HEAT,
    HVACMode.COOL: AC_MODE_COOL,
    HVACMode.FAN_ONLY: AC_MODE_FAN,
    HVACMode.DRY: AC_MODE_DRY,
}
_AC_TO_HA_MODE = {v: k for k, v in _HA_TO_AC_MODE.items()}
_SPEED_TO_FAN = {SPEED_LOW: "low", SPEED_MID: "medium", SPEED_HIGH: "high"}
_FAN_TO_SPEED = {v: k for k, v in _SPEED_TO_FAN.items()}


async def async_setup_entry(
    hass: HomeAssistant,
    entry: ConfigEntry,
    async_add_entities: AddEntitiesCallback,
) -> None:
    coord: LeelenLanCoordinator = hass.data[DOMAIN][entry.entry_id]["coordinator"]

    def _make(ent: LogicEntity) -> ClimateEntity | None:
        if ent.kind == "climate_ac":
            return LeelenAcClimate(coord, ent)
        if ent.kind == "climate_heat":
            return LeelenFloorClimate(coord, ent)
        return None

    async def _add(logic_list: list[LogicEntity]) -> None:
        entities: list[ClimateEntity] = []
        for ent in logic_list:
            key = coord.state_key(ent)
            if key in coord.created_keys:
                continue
            obj = _make(ent)
            if obj is None:
                continue
            entities.append(obj)
            coord.created_keys.add(key)
        if entities:
            async_add_entities(entities)

    coord.register_entity_adder(_add)
    await _add(coord.entities)


class _BaseClimate(CoordinatorEntity[LeelenLanCoordinator], ClimateEntity):
    _attr_has_entity_name = True
    _attr_temperature_unit = UnitOfTemperature.CELSIUS

    def __init__(self, coordinator: LeelenLanCoordinator, ent: LogicEntity) -> None:
        super().__init__(coordinator)
        self._ent = ent
        self._attr_unique_id = (
            f"{coordinator.group_id}_{ent.did}_{ent.siid}_{ent.service_type}"
        )
        self._attr_name = ent.name
        self._attr_device_info = {
            "identifiers": {(DOMAIN, ent.did)},
            "name": ent.physic_name or ent.name,
            "manufacturer": "Leelen",
            "model": ent.model or None,
            "via_device": (DOMAIN, coordinator.gateway_did),
        }

    @property
    def available(self) -> bool:
        return self.coordinator.last_update_success and self.coordinator.is_present(
            self._ent
        )

    @property
    def _state(self) -> dict[str, Any]:
        return self.coordinator.get_state(self._ent)

    @property
    def current_temperature(self) -> Optional[float]:
        fiids = self._state.get("_fiids") or {}
        val = fiids.get(FIID_TEMP) or {}
        for k in ("temp", "value"):
            raw = val.get(k)
            if raw is None:
                continue
            try:
                return float(raw)
            except (TypeError, ValueError):
                return None
        return None

    async def _ctrl(self, **kwargs: Any) -> None:
        # 控制回包本身是 notifyFIIDS，由长连接回调更新状态，无需全量轮询
        await self.hass.async_add_executor_job(
            lambda: self.coordinator.control(self._ent, **kwargs)
        )


class LeelenAcClimate(_BaseClimate):
    """中央空调（fiid 49411）。"""

    _attr_supported_features = (
        ClimateEntityFeature.TARGET_TEMPERATURE
        | ClimateEntityFeature.FAN_MODE
        | ClimateEntityFeature.TURN_ON
        | ClimateEntityFeature.TURN_OFF
    )
    _attr_hvac_modes = [
        HVACMode.OFF,
        HVACMode.HEAT,
        HVACMode.COOL,
        HVACMode.FAN_ONLY,
        HVACMode.DRY,
    ]
    _attr_fan_modes = FAN_MODES
    _attr_min_temp = 16
    _attr_max_temp = 30
    _attr_target_temperature_step = 1

    @property
    def hvac_mode(self) -> HVACMode:
        st = self._state
        if int(st.get("onOff") or 0) == 0:
            return HVACMode.OFF
        return _AC_TO_HA_MODE.get(int(st.get("mode") or AC_MODE_COOL), HVACMode.COOL)

    @property
    def hvac_action(self) -> Optional[HVACAction]:
        if self.hvac_mode == HVACMode.OFF:
            return HVACAction.OFF
        mapping = {
            HVACMode.HEAT: HVACAction.HEATING,
            HVACMode.COOL: HVACAction.COOLING,
            HVACMode.DRY: HVACAction.DRYING,
            HVACMode.FAN_ONLY: HVACAction.FAN,
        }
        return mapping.get(self.hvac_mode)

    @property
    def target_temperature(self) -> Optional[float]:
        val = self._state.get("setTemp")
        return float(val) if val is not None else None

    @property
    def fan_mode(self) -> Optional[str]:
        raw = self._state.get("windSpeed")
        if raw is None:
            return None
        return _SPEED_TO_FAN.get(int(raw))

    async def async_set_hvac_mode(self, hvac_mode: HVACMode) -> None:
        if hvac_mode == HVACMode.OFF:
            await self._ctrl(fiid=FIID_AC, on=0)
            return
        mode = _HA_TO_AC_MODE.get(hvac_mode)
        if mode is None:
            return
        await self._ctrl(fiid=FIID_AC, on=1, mode=mode)

    async def async_set_temperature(self, **kwargs: Any) -> None:
        temp = kwargs.get(ATTR_TEMPERATURE)
        if temp is None:
            return
        await self._ctrl(fiid=FIID_AC, on=1, set_temp=int(temp))

    async def async_set_fan_mode(self, fan_mode: str) -> None:
        speed = _FAN_TO_SPEED.get(fan_mode)
        if speed is None:
            return
        await self._ctrl(fiid=FIID_AC, on=1, wind_speed=speed)

    async def async_turn_on(self) -> None:
        st = self._state
        mode = int(st.get("mode") or AC_MODE_COOL)
        await self._ctrl(fiid=FIID_AC, on=1, mode=mode)

    async def async_turn_off(self) -> None:
        await self._ctrl(fiid=FIID_AC, on=0)


class LeelenFloorClimate(_BaseClimate):
    """地暖执行器（fiid 49415）。"""

    _attr_supported_features = (
        ClimateEntityFeature.TARGET_TEMPERATURE
        | ClimateEntityFeature.TURN_ON
        | ClimateEntityFeature.TURN_OFF
    )
    _attr_hvac_modes = [HVACMode.OFF, HVACMode.HEAT]
    _attr_min_temp = 10
    _attr_max_temp = 35
    _attr_target_temperature_step = 1

    @property
    def hvac_mode(self) -> HVACMode:
        return HVACMode.HEAT if int(self._state.get("onOff") or 0) else HVACMode.OFF

    @property
    def hvac_action(self) -> Optional[HVACAction]:
        return HVACAction.HEATING if self.hvac_mode == HVACMode.HEAT else HVACAction.OFF

    @property
    def target_temperature(self) -> Optional[float]:
        val = self._state.get("setTemp")
        return float(val) if val is not None else None

    async def async_set_hvac_mode(self, hvac_mode: HVACMode) -> None:
        if hvac_mode == HVACMode.OFF:
            await self._ctrl(fiid=FIID_FLOOR, on=0)
        elif hvac_mode == HVACMode.HEAT:
            await self._ctrl(fiid=FIID_FLOOR, on=1)

    async def async_set_temperature(self, **kwargs: Any) -> None:
        temp = kwargs.get(ATTR_TEMPERATURE)
        if temp is None:
            return
        await self._ctrl(fiid=FIID_FLOOR, on=1, set_temp=int(temp))

    async def async_turn_on(self) -> None:
        await self._ctrl(fiid=FIID_FLOOR, on=1)

    async def async_turn_off(self) -> None:
        await self._ctrl(fiid=FIID_FLOOR, on=0)
