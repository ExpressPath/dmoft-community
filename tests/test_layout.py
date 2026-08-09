from dmoft.optical.layout import DMOFT_C4_R1_STATIC_LAYOUT


def test_static_layout_has_exact_capacity_and_no_pilot_overlap() -> None:
    layout = DMOFT_C4_R1_STATIC_LAYOUT
    data_coordinates: set[tuple[int, int]] = set()
    pilot_coordinates: set[tuple[int, int]] = set()

    for tile_column, tile_row in layout.iter_tiles():
        data_coordinates.update(layout.iter_tile_data_cells(tile_column, tile_row))
        pilot_coordinates.update(
            (x, y) for x, y, _ in layout.iter_tile_pilots(tile_column, tile_row)
        )

    assert layout.active_modules == 232
    assert layout.header_block_capacity == 672
    assert len(data_coordinates) == layout.data_symbol_capacity == 40_320
    assert len(pilot_coordinates) == 2_688
    assert data_coordinates.isdisjoint(pilot_coordinates)
    assert layout.payload_capacity_bytes == 10_080


def test_tile_coordinates_are_bounds_checked() -> None:
    layout = DMOFT_C4_R1_STATIC_LAYOUT

    for column, row in [(-1, 0), (layout.tile_columns, 0), (0, -1), (0, layout.tile_rows)]:
        try:
            layout.tile_origin(column, row)
        except ValueError:
            pass
        else:
            raise AssertionError("out-of-range tile coordinate was accepted")
