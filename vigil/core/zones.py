"""Validation and geometry for normalized image-coordinate restricted zones."""
from __future__ import annotations

from math import isfinite
from typing import Iterable, Sequence

Point = tuple[float, float]
Polygon = tuple[Point, ...]


def validate_polygon(points: Iterable[Sequence[float]]) -> Polygon:
    """Return a normalized, closed-or-open polygon; reject degenerate shapes.

    Coordinates are normalized to the image dimensions (0..1), allowing the
    same zone to survive resolution changes. A repeated closing vertex is
    accepted and removed. Self-intersections are intentionally rejected.
    """
    try:
        vertices = tuple((float(point[0]), float(point[1])) for point in points)
    except (TypeError, ValueError, IndexError, OverflowError) as exc:
        raise ValueError("polygon must be an iterable of 2D coordinate pairs") from exc
    if len(vertices) > 1 and vertices[0] == vertices[-1]:
        vertices = vertices[:-1]
    if not 3 <= len(vertices) <= 64:
        raise ValueError("polygon must contain between 3 and 64 vertices")
    for x, y in vertices:
        if not isfinite(x) or not isfinite(y) or not (0 <= x <= 1 and 0 <= y <= 1):
            raise ValueError("polygon coordinates must be finite values from 0 to 1")
    if len(set(vertices)) < 3 or abs(_signed_area(vertices)) < 1e-9:
        raise ValueError("polygon must have non-zero area and at least 3 distinct points")
    if _self_intersects(vertices):
        raise ValueError("polygon must not self-intersect")
    return vertices


def _signed_area(polygon: Sequence[Point]) -> float:
    return sum(
        polygon[i][0] * polygon[(i + 1) % len(polygon)][1]
        - polygon[(i + 1) % len(polygon)][0] * polygon[i][1]
        for i in range(len(polygon))
    ) / 2


def _orientation(a: Point, b: Point, c: Point) -> float:
    return (b[0] - a[0]) * (c[1] - a[1]) - (b[1] - a[1]) * (c[0] - a[0])


def _on_segment(a: Point, b: Point, p: Point, eps: float = 1e-10) -> bool:
    return (abs(_orientation(a, b, p)) <= eps
            and min(a[0], b[0]) - eps <= p[0] <= max(a[0], b[0]) + eps
            and min(a[1], b[1]) - eps <= p[1] <= max(a[1], b[1]) + eps)


def _segments_intersect(a: Point, b: Point, c: Point, d: Point) -> bool:
    o1, o2 = _orientation(a, b, c), _orientation(a, b, d)
    o3, o4 = _orientation(c, d, a), _orientation(c, d, b)
    if ((o1 > 0 > o2 or o2 > 0 > o1) and (o3 > 0 > o4 or o4 > 0 > o3)):
        return True
    return any((_on_segment(a, b, c), _on_segment(a, b, d),
                _on_segment(c, d, a), _on_segment(c, d, b)))


def _self_intersects(polygon: Sequence[Point]) -> bool:
    count = len(polygon)
    for i in range(count):
        a, b = polygon[i], polygon[(i + 1) % count]
        for j in range(i + 1, count):
            # Adjacent edges share a legal endpoint; skip them, including wraparound.
            if j == i or j == (i + 1) % count or (j + 1) % count == i:
                continue
            c, d = polygon[j], polygon[(j + 1) % count]
            if _segments_intersect(a, b, c, d):
                return True
    return False


def point_in_polygon(point: Sequence[float], polygon: Sequence[Point]) -> bool:
    """Ray-cast containment. A point on the polygon boundary counts as inside."""
    if len(point) != 2 or not all(isfinite(float(v)) for v in point):
        return False
    x, y = float(point[0]), float(point[1])
    inside = False
    for i, a in enumerate(polygon):
        b = polygon[(i + 1) % len(polygon)]
        if _on_segment(a, b, (x, y)):
            return True
        if (a[1] > y) != (b[1] > y):
            crossing_x = (b[0] - a[0]) * (y - a[1]) / (b[1] - a[1]) + a[0]
            if x < crossing_x:
                inside = not inside
    return inside
