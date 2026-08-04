"""新风 fan 实体。"""

from __future__ import annotations

from typing import Any, Optional

from homeassistant.components.fan import FanEntity, FanEntityFeature
from homeassistant.config_entries import ConfigEntry
from homeassistant.core import HomeAssistant
from homeassistant.helpers.entity_platform import AddEntitiesCallback
from homeassistant.helpers.update_coordinator import CoordinatorEntity
from homeassistant.util.percentage import (
    ordered_list_item_to_percentage,
    percentage_to_ordered_list_item,
)

from .const import DOMAIN, FIID_FRESH, SPEED_HIGH, SPEED_LOW, SPEED_MID
from .coordinator import LeelenLanCoordinator, LogicEntity

ORDERED_SPEEDS = ["low", "medium", "high"]
_SPEED_NAME = {SPEED_LOW: "low", SPEED_MID: "medium", SPEED_HIGH: "high"}
_NAME_SPEED = {v: k for k, v in _SPEED_NAME.items()}


async def async_setup_entry(
    hass: HomeAssistant,
    entry: ConfigEntry,
    async_add_entities: AddEntitiesCallback,
) -> None:
    coord: LeelenLanCoordinator = hass.data[DOMAIN][entry.entry_id]["coordinator"]

    async def _add(logic_list: list[LogicEntity]) -> None:
        entities: list[LeelenFreshFan] = []
        for ent in logic_list:
            if ent.kind != "fan":
                continue
            key = coord.state_key(ent)
            if key in coord.created_keys:
                continue
            entities.append(LeelenFreshFan(coord, ent))
            coord.created_keys.add(key)
        if entities:
            async_add_entities(entities)

    coord.register_entity_adder(_add)
    await _add(coord.entities)


class LeelenFreshFan(CoordinatorEntity[LeelenLanCoordinator], FanEntity):
    _attr_has_entity_name = True
    _attr_supported_features = (
        FanEntityFeature.SET_SPEED
        | FanEntityFeature.TURN_ON
        | FanEntityFeature.TURN_OFF
    )
    _attr_speed_count = len(ORDERED_SPEEDS)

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
    def is_on(self) -> bool:
        return int(self._state.get("onOff") or 0) == 1

    @property
    def percentage(self) -> Optional[int]:
        if not self.is_on:
            return 0
        gear = self._state.get("gear")
        if gear is None:
            return None
        name = _SPEED_NAME.get(int(gear))
        if name is None:
            return None
        return ordered_list_item_to_percentage(ORDERED_SPEEDS, name)

    async def async_turn_on(
        self,
        percentage: Optional[int] = None,
        preset_mode: Optional[str] = None,
        **kwargs: Any,
    ) -> None:
        gear = None
        if percentage is not None and percentage > 0:
            name = percentage_to_ordered_list_item(ORDERED_SPEEDS, percentage)
            gear = _NAME_SPEED[name]
        elif self._state.get("gear") is not None:
            gear = int(self._state["gear"])
        else:
            gear = SPEED_MID
        await self._ctrl(on=1, gear=gear)

    async def async_turn_off(self, **kwargs: Any) -> None:
        await self._ctrl(on=0)

    async def async_set_percentage(self, percentage: int) -> None:
        if percentage <= 0:
            await self.async_turn_off()
            return
        name = percentage_to_ordered_list_item(ORDERED_SPEEDS, percentage)
        await self._ctrl(on=1, gear=_NAME_SPEED[name])

    async def _ctrl(self, **kwargs: Any) -> None:
        await self.hass.async_add_executor_job(
            lambda: self.coordinator.control(self._ent, fiid=FIID_FRESH, **kwargs)
        )
