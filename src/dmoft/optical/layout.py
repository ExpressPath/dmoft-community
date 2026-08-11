from __future__ import annotations

from collections.abc import Iterator
from dataclasses import dataclass

PilotOffsets = tuple[tuple[int, int, int], ...]


@dataclass(frozen=True, slots=True)
class StaticFrameLayout:
    """Frozen logical geometry for the Phase 1 C4 laboratory frame.

    Coordinates exposed by this class are relative to the active square. The
    rendered image adds the quiet zone around that square.
    """

    total_modules: int = 240
    quiet_zone_modules: int = 4
    finder_size_modules: int = 7
    header_x: int = 4
    header_y: int = 13
    header_width_modules: int = 224
    header_height_modules: int = 12
    header_bit_size_modules: int = 2
    calibration_x: int = 14
    calibration_y: int = 3
    calibration_width_modules: int = 204
    calibration_height_modules: int = 7
    timing_row: int = 26
    timing_column: int = 229
    data_x: int = 4
    data_y: int = 28
    data_width_cells: int = 224
    data_height_cells: int = 192
    tile_width_cells: int = 8
    tile_height_cells: int = 8

    @property
    def active_modules(self) -> int:
        return self.total_modules - (2 * self.quiet_zone_modules)

    @property
    def finder_origins(self) -> tuple[tuple[int, int], ...]:
        far = self.active_modules - self.finder_size_modules - 3
        return ((3, 3), (far, 3), (3, far))

    @property
    def header_block_columns(self) -> int:
        return self.header_width_modules // self.header_bit_size_modules

    @property
    def header_block_rows(self) -> int:
        return self.header_height_modules // self.header_bit_size_modules

    @property
    def header_block_capacity(self) -> int:
        return self.header_block_columns * self.header_block_rows

    @property
    def tile_columns(self) -> int:
        return self.data_width_cells // self.tile_width_cells

    @property
    def tile_rows(self) -> int:
        return self.data_height_cells // self.tile_height_cells

    @property
    def pilot_offsets(self) -> tuple[tuple[int, int, int], ...]:
        return (
            (0, 0, 0),
            (self.tile_width_cells - 1, 0, 1),
            (0, self.tile_height_cells - 1, 2),
            (self.tile_width_cells - 1, self.tile_height_cells - 1, 3),
        )

    @property
    def data_symbol_capacity(self) -> int:
        return self.data_symbol_capacity_for(self.pilot_offsets)

    @property
    def payload_capacity_bytes(self) -> int:
        # DMOFT-C4-R1 has exactly two bits per cell.
        return self.payload_capacity_bytes_for(
            bits_per_symbol=2,
            pilot_offsets=self.pilot_offsets,
        )

    def data_symbol_capacity_for(self, pilot_offsets: PilotOffsets) -> int:
        self._validate_pilot_offsets(pilot_offsets)
        tile_area = self.tile_width_cells * self.tile_height_cells
        data_per_tile = tile_area - len(pilot_offsets)
        return self.tile_columns * self.tile_rows * data_per_tile

    def payload_capacity_bytes_for(
        self,
        *,
        bits_per_symbol: int,
        pilot_offsets: PilotOffsets,
    ) -> int:
        if bits_per_symbol not in (1, 2, 3):
            raise ValueError("optical payload bits per symbol must be 1, 2, or 3")
        return self.data_symbol_capacity_for(pilot_offsets) * bits_per_symbol // 8

    def iter_header_blocks(self) -> Iterator[tuple[int, int]]:
        size = self.header_bit_size_modules
        for row in range(self.header_block_rows):
            for column in range(self.header_block_columns):
                yield self.header_x + (column * size), self.header_y + (row * size)

    def iter_calibration_cells(self, state_count: int = 4) -> Iterator[tuple[int, int, int]]:
        if state_count not in (2, 4, 8):
            raise ValueError("calibration state count must be 2, 4, or 8")
        for y_offset in range(self.calibration_height_modules):
            for x_offset in range(self.calibration_width_modules):
                x = self.calibration_x + x_offset
                y = self.calibration_y + y_offset
                yield x, y, (x_offset + y_offset) % state_count

    def iter_tiles(self) -> Iterator[tuple[int, int]]:
        for tile_row in range(self.tile_rows):
            for tile_column in range(self.tile_columns):
                yield tile_column, tile_row

    def tile_origin(self, tile_column: int, tile_row: int) -> tuple[int, int]:
        if not 0 <= tile_column < self.tile_columns:
            raise ValueError("tile column is outside the data region")
        if not 0 <= tile_row < self.tile_rows:
            raise ValueError("tile row is outside the data region")
        return (
            self.data_x + (tile_column * self.tile_width_cells),
            self.data_y + (tile_row * self.tile_height_cells),
        )

    def iter_tile_data_cells(
        self,
        tile_column: int,
        tile_row: int,
        *,
        pilot_offsets: PilotOffsets | None = None,
    ) -> Iterator[tuple[int, int]]:
        origin_x, origin_y = self.tile_origin(tile_column, tile_row)
        selected = self.pilot_offsets if pilot_offsets is None else pilot_offsets
        self._validate_pilot_offsets(selected)
        pilot_coordinates = {(x, y) for x, y, _ in selected}
        for local_y in range(self.tile_height_cells):
            for local_x in range(self.tile_width_cells):
                if (local_x, local_y) not in pilot_coordinates:
                    yield origin_x + local_x, origin_y + local_y

    def iter_tile_pilots(
        self,
        tile_column: int,
        tile_row: int,
        *,
        pilot_offsets: PilotOffsets | None = None,
    ) -> Iterator[tuple[int, int, int]]:
        origin_x, origin_y = self.tile_origin(tile_column, tile_row)
        selected = self.pilot_offsets if pilot_offsets is None else pilot_offsets
        self._validate_pilot_offsets(selected)
        for local_x, local_y, symbol in selected:
            yield origin_x + local_x, origin_y + local_y, symbol

    def _validate_pilot_offsets(self, pilot_offsets: PilotOffsets) -> None:
        if not pilot_offsets:
            raise ValueError("pilot offsets must not be empty")
        coordinates = {(x, y) for x, y, _ in pilot_offsets}
        if len(coordinates) != len(pilot_offsets):
            raise ValueError("pilot coordinates must be unique")
        if any(
            not 0 <= x < self.tile_width_cells or not 0 <= y < self.tile_height_cells
            for x, y, _ in pilot_offsets
        ):
            raise ValueError("pilot coordinate is outside the tile")


DMOFT_C4_R1_STATIC_LAYOUT = StaticFrameLayout()
