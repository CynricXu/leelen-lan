"""温湿度 sensor 实体。"""

from __future__ import annotations

from typing import Any, Optional

from homeassistant.components.sensor import (
    SensorDeviceClass,
    SensorEntity,
    SensorStateClass,
)
from homeassistant.config_entries import ConfigEntry
from homeassistant.const import PERCENTAGE, UnitOfTemperature
from homeassistant.core import HomeAssistant
from homeassistant.helpers.entity_platform import AddEntitiesCallback
from homeassistant.helpers.update_coordinator import CoordinatorEntity

from .const import DOMAIN, FIID_HUMIDITY, FIID_TEMP
from .coordinator import LeelenLanCoordinator, LogicEntity


async def async_setup_entry(
    hass: HomeAssistant,
    entry: ConfigEntry,
    async_add_entities: AddEntitiesCallback,
) -> None:
    coord: LeelenLanCoordinator = hass.data[DOMAIN][entry.entry_id]["coordinator"]

    async def _add(logic_list: list[LogicEntity]) -> None:
        entities: list[SensorEntity] = []
        for ent in logic_list:
            if ent.kind != "sensor":
                continue
            key = coord.state_key(ent)
            if key in coord.created_keys:
                continue
            entities.append(LeelenTempSensor(coord, ent))
            entities.append(LeelenHumiditySensor(coord, ent))
            coord.created_keys.add(key)
        if entities:
            async_add_entities(entities)

    coord.register_entity_adder(_add)
    await _add(coord.entities)


class _BaseEnvSensor(CoordinatorEntity[LeelenLanCoordinator], SensorEntity):
    _attr_has_entity_name = True

    def __init__(
        self,
        coordinator: LeelenLanCoordinator,
        ent: LogicEntity,
        *,
        suffix: str,
        name: str,
    ) -> None:
        super().__init__(coordinator)
        self._ent = ent
        self._attr_unique_id = (
            f"{coordinator.group_id}_{ent.did}_{ent.siid}_{ent.service_type}_{suffix}"
        )
        self._attr_name = name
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


class LeelenTempSensor(_BaseEnvSensor):
    _attr_device_class = SensorDeviceClass.TEMPERATURE
    _attr_state_class = SensorStateClass.MEASUREMENT
    _attr_native_unit_of_measurement = UnitOfTemperature.CELSIUS

    def __init__(self, coordinator: LeelenLanCoordinator, ent: LogicEntity) -> None:
        super().__init__(coordinator, ent, suffix="temp", name="温度")

    @property
    def native_value(self) -> Optional[float]:
        fiids = self._state.get("_fiids") or {}
        val = (fiids.get(FIID_TEMP) or {}).get("temp")
        if val is None:
            val = self._state.get("temp")
        return float(val) if val is not None else None


class LeelenHumiditySensor(_BaseEnvSensor):
    _attr_device_class = SensorDeviceClass.HUMIDITY
    _attr_state_class = SensorStateClass.MEASUREMENT
    _attr_native_unit_of_measurement = PERCENTAGE

    def __init__(self, coordinator: LeelenLanCoordinator, ent: LogicEntity) -> None:
        super().__init__(coordinator, ent, suffix="humidity", name="湿度")

    @property
    def native_value(self) -> Optional[float]:
        fiids = self._state.get("_fiids") or {}
        val = (fiids.get(FIID_HUMIDITY) or {}).get("humidity")
        if val is None:
            val = self._state.get("humidity")
        return float(val) if val is not None else None
