"""Installation metadata matching the existing inventory form vocabulary."""

from __future__ import annotations

from typing import Any

COMMON_KEYS = (
    "name",
    "category",
    "type",
    "brand",
    "model",
    "serial",
    "ip",
    "site",
    "locationId",
    "assigneeId",
    "cost",
    "statusId",
    "image",
    "description",
)
FIELD_TYPES = frozenset({"text", "textarea", "number", "date", "select", "boolean", "url"})

#: Category names the interface already translates when the stored catalog still
#: carries the seed caption. Reports read like the interface, so the catalog
#: projection uses the same names instead of printing the raw English seed.
_DEFAULT_CATEGORY_NAMES = {
    "notebooks": {"es": "Portátiles", "en": "Laptops"},
    "switches": {"es": "Conmutadores", "en": "Switches"},
    "routers": {"es": "Enrutadores", "en": "Routers"},
    "ups": {"es": "SAI", "en": "UPS"},
}
_CATEGORY_NAME_ALIASES = {
    alias: category
    for category, names in _DEFAULT_CATEGORY_NAMES.items()
    for alias in (category, names["es"], names["en"])
}


def default_category_label(label: str, locale: str | None) -> str:
    """Translate an untouched seed category caption into ``locale``.

    Only the known default captions are mapped; a name the department edited is
    returned unchanged so a deliberate label is never overwritten.
    """
    alias = _CATEGORY_NAME_ALIASES.get(str(label or "").strip().casefold())
    if alias is None:
        return label
    return _DEFAULT_CATEGORY_NAMES[alias].get((locale or "es")[:2].lower(), label)


#: Built-in English captions; the Spanish column is the source text (D3/D9).
_ENGLISH_FIELDS = {
    "serial": "Serial number",
    "cpu": "Processor",
    "ram": "RAM",
    "storage": "Storage",
    "os": "Operating system",
    "mac": "MAC address",
    "firmware": "Firmware",
    "ports": "Ports",
    "rack": "Rack / unit",
    "resolution": "Resolution",
    "fovAngle": "Field of view",
    "nightVision": "Night vision",
    "poe": "PoE power",
    "upsCapacity": "Capacity",
    "batteryLife": "Runtime",
    "vmHost": "Host",
    "vmCpu": "vCPU",
    "vmRam": "Assigned RAM",
    "vmDisk": "Virtual disk",
    "containerImage": "Image",
    "containerHost": "Container host",
    "containerPorts": "Published ports",
}
_ENGLISH_CATEGORIES = {
    "computadoras": "Computers",
    "notebooks": "Laptops",
    "servidores": "Servers",
    "virtualizacion": "Virtual machines",
    "docker": "Docker containers",
    "lxc": "LXC containers",
    "contenedores": "Containers",
    "switches": "Switches",
    "routers": "Routers",
    "impresoras": "Printers",
    "ups": "UPS",
    "camaras": "Cameras",
    "monitores": "Monitors",
    "otros": "Other devices",
}
_ENGLISH_STATUSES = {
    "in_use": "Assigned",
    "in_storage": "In storage",
    "maintenance": "Under maintenance",
    "retired": "Retired",
}


def installation_catalog() -> dict[str, list[dict[str, Any]]]:
    """Return fresh defaults, never accounts or inventory records."""
    field_specs = [
        ("serial", "Número de serie", "text"),
        ("cpu", "Procesador", "text"),
        ("ram", "Memoria RAM", "number"),
        ("storage", "Almacenamiento", "text"),
        ("os", "Sistema operativo", "text"),
        ("mac", "Dirección MAC", "text"),
        ("firmware", "Firmware", "text"),
        ("ports", "Puertos", "number"),
        ("rack", "Rack / unidad", "text"),
        ("resolution", "Resolución", "text"),
        ("fovAngle", "Ángulo de visión", "text"),
        ("nightVision", "Visión nocturna", "boolean"),
        ("poe", "Alimentación PoE", "boolean"),
        ("upsCapacity", "Capacidad", "text"),
        ("batteryLife", "Autonomía", "text"),
        ("vmHost", "Host", "text"),
        ("vmCpu", "vCPU", "number"),
        ("vmRam", "RAM asignada", "number"),
        ("vmDisk", "Disco virtual", "text"),
        ("containerImage", "Imagen", "text"),
        ("containerHost", "Host de contenedores", "text"),
        ("containerPorts", "Puertos publicados", "text"),
    ]
    fields = [
        dict(
            key=k,
            label=label,
            labels={"es": label, "en": _ENGLISH_FIELDS[k]},
            type=kind,
            active=True,
            required=False,
            options=[],
            unit="",
            hint="",
            maxLength=500,
        )
        for k, label, kind in field_specs
    ]
    computer = ["cpu", "ram", "storage", "os", "mac"]
    container = ["containerImage", "containerHost", "containerPorts"]
    category_specs = [
        ("computadoras", "Computadoras", "PC", "Computadora", "monitor", computer),
        ("notebooks", "Portátiles", "NB", "Notebook", "laptop", computer),
        ("servidores", "Servidores", "SER", "Servidor", "server", [*computer, "rack"]),
        (
            "virtualizacion",
            "Máquinas virtuales",
            "VM",
            "Máquina virtual",
            "server",
            ["vmHost", "vmCpu", "vmRam", "vmDisk", "os"],
        ),
        ("docker", "Contenedores Docker", "DCK", "Docker", "box", container),
        ("lxc", "Contenedores LXC", "LXC", "LXC", "box", container),
        ("contenedores", "Contenedores", "CTR", "Contenedor", "box", container),
        (
            "switches",
            "Conmutadores",
            "SW",
            "Switch",
            "network",
            ["ports", "firmware", "rack", "mac"],
        ),
        ("routers", "Enrutadores", "RTR", "Router", "network", ["ports", "firmware", "mac"]),
        ("impresoras", "Impresoras", "IMP", "Impresora", "printer", ["firmware", "mac", "ports"]),
        ("ups", "SAI", "UPS", "UPS", "battery", ["upsCapacity", "batteryLife", "rack"]),
        (
            "camaras",
            "Cámaras",
            "CAM",
            "Cámara IP",
            "camera",
            ["resolution", "fovAngle", "nightVision", "poe"],
        ),
        ("monitores", "Monitores", "MON", "Monitor", "monitor", ["resolution"]),
        ("otros", "Otros dispositivos", "OTRO", "Equipo", "box", []),
    ]
    categories = [
        dict(
            id=k,
            label=label,
            labels={"es": label, "en": _ENGLISH_CATEGORIES[k]},
            prefix=prefix,
            type=kind,
            icon=icon,
            active=True,
            fov=k == "camaras",
            tech=list(tech),
            quick=["name", "type", "brand", "model", "site", "locationId", "assigneeId", "ip"],
            advanced=["serial", "cost", "statusId", "description"],
            transitions=None,
        )
        for k, label, prefix, kind, icon, tech in category_specs
    ]
    statuses = [
        dict(
            id=k,
            label=label,
            labels={"es": label, "en": _ENGLISH_STATUSES[k]},
            tone=tone,
            final=final,
            active=True,
        )
        for k, label, tone, final in [
            ("in_use", "Asignado", "ok", False),
            ("in_storage", "En resguardo", "hold", False),
            ("maintenance", "Mantenimiento", "warn", False),
            ("retired", "Dado de baja", "down", True),
        ]
    ]
    return dict(
        fields=fields,
        categories=categories,
        statuses=statuses,
        rules=[
            dict(
                id="identification",
                separator="-",
                quickPad=2,
                siteCodeLength=3,
                includeSite=True,
                order="site-type",
                siteCodes={},
            ),
            dict(id="transitions", transitions=None),
        ],
    )
