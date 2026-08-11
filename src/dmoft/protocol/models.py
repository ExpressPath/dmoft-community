from __future__ import annotations

from dataclasses import asdict, dataclass
from enum import StrEnum
from math import log2
from typing import Any


class ColorProfileId(StrEnum):
    """Color modulation identifiers defined by protocol v0.1."""

    C4_R = "C4-R"
    C8_F = "C8-F"
    BW_D = "BW-D"


@dataclass(frozen=True, slots=True)
class GeometryProfile:
    finder_count: int
    tile_width_cells: int
    tile_height_cells: int
    pilot_cells_per_tile: int
    colored_core_ratio: float

    def __post_init__(self) -> None:
        if self.finder_count < 3:
            raise ValueError("at least three finder patterns are required")
        if self.tile_width_cells <= 0 or self.tile_height_cells <= 0:
            raise ValueError("tile dimensions must be positive")
        tile_area = self.tile_width_cells * self.tile_height_cells
        if not 0 < self.pilot_cells_per_tile < tile_area:
            raise ValueError("pilot count must be smaller than the tile area")
        if not 0.5 <= self.colored_core_ratio <= 0.9:
            raise ValueError("colored core ratio must be between 0.5 and 0.9")


@dataclass(frozen=True, slots=True)
class ColorProfile:
    profile_id: ColorProfileId
    palette_rgb: tuple[tuple[int, int, int], ...]
    erasure_threshold: float
    guard_rgb: tuple[int, int, int] = (255, 255, 255)

    def __post_init__(self) -> None:
        state_count = len(self.palette_rgb)
        if state_count < 2 or state_count & (state_count - 1):
            raise ValueError("palette size must be a power of two")
        if len(set(self.palette_rgb)) != state_count:
            raise ValueError("palette colors must be unique")
        if any(channel < 0 or channel > 255 for color in self.palette_rgb for channel in color):
            raise ValueError("RGB channels must be in the range 0..255")
        if len(self.guard_rgb) != 3 or any(
            channel < 0 or channel > 255 for channel in self.guard_rgb
        ):
            raise ValueError("guard RGB channels must be a three-tuple in the range 0..255")
        if self.erasure_threshold < 0:
            raise ValueError("erasure threshold cannot be negative")

    @property
    def states_per_cell(self) -> int:
        return len(self.palette_rgb)

    @property
    def bits_per_cell(self) -> int:
        return int(log2(self.states_per_cell))


@dataclass(frozen=True, slots=True)
class InnerFecProfile:
    header_redundancy: float
    payload_redundancy: float

    def __post_init__(self) -> None:
        if not 0 <= self.header_redundancy < 1:
            raise ValueError("header redundancy must be in [0, 1)")
        if not 0 <= self.payload_redundancy < 1:
            raise ValueError("payload redundancy must be in [0, 1)")


@dataclass(frozen=True, slots=True)
class OpticalProfile:
    name: str
    profile_version: str
    geometry: GeometryProfile
    colors: ColorProfile
    inner_fec: InnerFecProfile
    frame_rate: int
    chunk_size_bytes: int
    outer_repair_overhead: float
    tile_pilot_offsets: tuple[tuple[int, int, int], ...]
    experimental: bool = False

    def __post_init__(self) -> None:
        if not self.name:
            raise ValueError("profile name is required")
        if not 1 <= self.frame_rate <= 60:
            raise ValueError("frame rate must be in the range 1..60")
        if self.chunk_size_bytes <= 0:
            raise ValueError("chunk size must be positive")
        if not 0 <= self.outer_repair_overhead < 1:
            raise ValueError("outer repair overhead must be in [0, 1)")
        if len(self.tile_pilot_offsets) != self.geometry.pilot_cells_per_tile:
            raise ValueError("tile pilot pattern must match the geometry pilot count")
        coordinates = {(x, y) for x, y, _ in self.tile_pilot_offsets}
        if len(coordinates) != len(self.tile_pilot_offsets):
            raise ValueError("tile pilot coordinates must be unique")
        if any(
            not 0 <= x < self.geometry.tile_width_cells
            or not 0 <= y < self.geometry.tile_height_cells
            for x, y, _ in self.tile_pilot_offsets
        ):
            raise ValueError("tile pilot coordinate is outside the tile")
        symbols = {symbol for _, _, symbol in self.tile_pilot_offsets}
        if symbols != set(range(self.colors.states_per_cell)):
            raise ValueError("tile pilots must observe every palette state")

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)
