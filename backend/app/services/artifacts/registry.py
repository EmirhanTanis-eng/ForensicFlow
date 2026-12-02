import codecs
import os
import re
from datetime import UTC, datetime
from itertools import islice

from app.services.artifacts.common import ArtifactError, filetime, row

DEVICE_PROPERTY_GUID = "{83da6326-97a6-4088-9453-a1923f573b29}"
DEVICE_DATES = ((101, "First installation"), (102, "Last arrival"), (103, "Last removal"))
EXPLORER = r"Software\Microsoft\Windows\CurrentVersion\Explorer"
UNINSTALL = r"Microsoft\Windows\CurrentVersion\Uninstall"
OS_VERSION = r"Microsoft\Windows NT\CurrentVersion"


class OfflineKeys:
    def __init__(self, hive, library):
        self.hive = hive
        self.missing = library.RegistryKeyNotFoundException

    def keys(self, path):
        try:
            return [key.name() for key in self.hive.open(path).subkeys()[:2000]]
        except self.missing:
            return []

    def values(self, path, names=None):
        try:
            values = self.hive.open(path).values()
        except self.missing:
            return {}
        return {(item.name() if names is None else item.name().casefold()): item.value() for item in islice(values, 2000)
                if names is None or item.name().casefold() in names}

    def timestamp(self, path):
        try:
            return self.hive.open(path).timestamp().replace(tzinfo=UTC).isoformat()
        except (self.missing, OverflowError, ValueError):
            return None


class LiveKeys:
    def __init__(self, root, library):
        self.root = root
        self.winreg = library
        self.access_denied = False

    def keys(self, path):
        try:
            with self.winreg.OpenKey(self.root, path) as handle:
                return [self.winreg.EnumKey(handle, index)
                        for index in range(min(self.winreg.QueryInfoKey(handle)[0], 2000))]
        except PermissionError:
            self.access_denied = True
            return []
        except FileNotFoundError:
            return []

    def values(self, path, names=None):
        try:
            with self.winreg.OpenKey(self.root, path) as handle:
                if names is None:
                    return {name: value for name, value, _ in (
                        self.winreg.EnumValue(handle, index)
                        for index in range(min(self.winreg.QueryInfoKey(handle)[1], 2000))
                    )}
                values = {}
                for name in names:
                    try:
                        values[name] = self.winreg.QueryValueEx(handle, name)[0]
                    except FileNotFoundError:
                        continue
                return values
        except PermissionError:
            self.access_denied = True
            return {}
        except FileNotFoundError:
            return {}

    def timestamp(self, path):
        try:
            with self.winreg.OpenKey(self.root, path) as handle:
                return filetime(self.winreg.QueryInfoKey(handle)[2])
        except PermissionError:
            self.access_denied = True
            return None
        except FileNotFoundError:
            return None


def property_time(keys, instance_path, pid):
    path = instance_path + f"\\Properties\\{DEVICE_PROPERTY_GUID}\\{pid:04x}"
    for suffix in ("", r"\00000000"):
        values = keys.values(path + suffix, {"", "(default)", "data"})
        for value in values.values():
            if isinstance(value, bytes) and len(value) == 8:
                return filetime(int.from_bytes(value, "little"))
            if isinstance(value, datetime):
                timestamp = value.replace(tzinfo=UTC) if value.tzinfo is None else value.astimezone(UTC)
                if timestamp.year > 1601:
                    return timestamp.isoformat()
    return None


def usb_rows(keys, control_set, limit):
    rows = []
    total = 0
    for bus in ("USB", "USBSTOR"):
        bus_path = control_set + "\\Enum\\" + bus
        for model in keys.keys(bus_path):
            for instance in keys.keys(bus_path + "\\" + model):
                if total >= limit:
                    return rows, True
                total += 1
                path = bus_path + "\\" + model + "\\" + instance
                vals = keys.values(path, {"friendlyname", "devicedesc", "class", "mfg", "capabilities"})
                name = vals.get("friendlyname") or vals.get("devicedesc") or model
                classification = vals.get("class") or ("USB mass storage enumeration" if bus == "USBSTOR" else None)
                cap = vals.get("capabilities")
                serial = instance if (bus == "USB" and isinstance(cap, int) and cap & 0x10
                                      and "&" not in instance and "&MI_" not in model.upper()) else None
                vid = re.search(r"(?:^|&)VID_([0-9A-F]{4})(?:&|$)", model, re.I)
                pid = re.search(r"(?:^|&)PID_([0-9A-F]{4})(?:&|$)", model, re.I)
                property_dates = [(label, property_time(keys, path, prop)) for prop, label in DEVICE_DATES]
                details = dict(instance_id=f"{bus}\\{model}\\{instance}", registry_path=path,
                               vendor_id=vid.group(1).upper() if vid else None,
                               product_id=pid.group(1).upper() if pid else None,
                               serial=serial, device_class=classification, manufacturer=vals.get("mfg"),
                               first_installation=property_dates[0][1], last_arrival=property_dates[1][1],
                               last_removal=property_dates[2][1], registry_last_write=keys.timestamp(path))
                rows.append(row("USB device", name, **details))
                rows.extend(row("USB activity", name, stamp, label, instance_id=details["instance_id"],
                                registry_path=path) for label, stamp in property_dates if stamp)
    return rows, False


def system_rows(keys, root):
    computer = root + r"\Control\ComputerName\ComputerName"
    values = keys.values(computer, {"computername"})
    return [row("System", values["computername"], registry_path=computer)] if "computername" in values else []


def software_rows(keys, limit, prefix=""):
    rows = []
    path = prefix + OS_VERSION
    values = keys.values(path, {"productname", "displayversion", "currentbuild", "editionid", "installdate"})
    if values:
        install = values.get("installdate")
        stamp = filetime(116444736000000000 + install * 10000000) if isinstance(install, int) and install > 0 else None
        rows.append(row("Operating system", values.get("productname"), stamp, "Registry install date",
                        build=values.get("currentbuild"), edition=values.get("editionid"),
                        version=values.get("displayversion"), registry_path=path))
    roots = [UNINSTALL, "WOW6432Node\\" + UNINSTALL]
    for root in roots:
        root = prefix + root
        for child in keys.keys(root):
            path = root + "\\" + child
            item = keys.values(path, {"displayname", "displayversion", "publisher", "installdate"})
            if item.get("displayname"):
                rows.append(row("Installed application", item["displayname"], version=item.get("displayversion"),
                                publisher=item.get("publisher"), install_date_raw=item.get("installdate"),
                                registry_path=path))
                if len(rows) >= limit:
                    return rows
    return rows


def user_rows(keys, limit):
    rows = []
    path = EXPLORER + r"\RunMRU"
    values = {name.casefold(): value for name, value in keys.values(path).items()}
    order = values.get("mrulist")
    entries = list(order) if isinstance(order, str) else list(values)
    for item in entries[:limit]:
        command = values.get(item.casefold())
        if isinstance(command, str) and item != "mrulist":
            rows.append(row("RunMRU", command.removesuffix(r"\1"), registry_path=path, entry=item))
    path = EXPLORER + r"\RecentDocs"
    values = {name.casefold(): value for name, value in keys.values(path).items()}
    order = values.get("mrulistex")
    if isinstance(order, bytes):
        ids = [str(int.from_bytes(order[i:i + 4], "little")) for i in range(0, min(len(order), 4000) - 3, 4)]
    else:
        ids = [name for name in values if name.isdecimal()]
    for item in ids[:limit]:
        value = values.get(item)
        if not isinstance(value, bytes):
            continue
        stop = next((i for i in range(0, min(len(value) - 1, 2048), 2) if value[i:i + 2] == b"\0\0"), None)
        if stop:
            rows.append(row("RecentDocs", value[:stop].decode("utf-16-le", errors="replace"), registry_path=path))
    root = EXPLORER + r"\UserAssist"
    for group in keys.keys(root):
        path = root + "\\" + group + r"\Count"
        for name, value in keys.values(path).items():
            if not isinstance(value, bytes):
                continue
            count = int.from_bytes(value[4:8], "little") if len(value) == 72 else None
            when = filetime(int.from_bytes(value[60:68], "little")) if len(value) == 72 else None
            rows.append(row("UserAssist", codecs.decode(name, "rot_13"), when, "Recorded execution",
                            run_count=count, registry_path=path))
            if len(rows) >= limit:
                return rows[:limit]
    return rows[:limit]


def offline_registry(path, hive_kind, module, limit):
    from Registry import Registry
    with path.open("rb") as handle:
        header = handle.read(12)
    if len(header) != 12 or header[:4] != b"regf":
        raise ArtifactError("The file does not contain a Windows Registry hive header.")
    hive = Registry.Registry(str(path))
    keys = OfflineKeys(hive, Registry)
    warnings = []
    if header[4:8] != header[8:12]:
        warnings.append("The hive has pending changes. Transaction logs were not replayed.")
    if hive_kind == "auto":
        root = hive.hive_type().name.casefold()
        hive_kind = {"ntuser": "ntuser", "sam": "sam", "system": "system", "software": "software"}.get(root, "")
    if module == "usb" and hive_kind != "system":
        raise ArtifactError("USB analysis requires a SYSTEM Registry hive.")
    if hive_kind == "system":
        select = keys.values("Select", {"current"}).get("current")
        if not isinstance(select, int) or not 0 < select < 1000:
            raise ArtifactError("The SYSTEM hive does not identify its active ControlSet.")
        control = f"ControlSet{select:03d}"
        rows, truncated = usb_rows(keys, control, limit)
        if module != "usb":
            rows = system_rows(keys, control) + rows
        if truncated:
            warnings.append(f"USB enumeration reached the {limit}-device limit.")
        warnings.append("Device properties report first installation and last arrival/removal where present. First connection and complete session history require additional artifacts.")
    elif hive_kind == "software":
        rows = software_rows(keys, limit)
    elif hive_kind == "ntuser":
        rows = user_rows(keys, limit)
    elif hive_kind == "sam":
        for names in (r"SAM\Domains\Account\Users\Names", r"Domains\Account\Users\Names"):
            accounts = keys.keys(names)
            if accounts:
                break
        rows = [row("Local account", name, registry_path=names) for name in accounts[:limit]]
    else:
        raise ArtifactError("Supported hives are SYSTEM, SOFTWARE, SAM and NTUSER.DAT.")
    return {"rows": rows, "warnings": warnings, "hive": hive_kind}


def live_registry(module, limit):
    if os.name != "nt":
        raise ArtifactError("Live Registry analysis is available only on Windows.")
    import winreg
    machine = LiveKeys(winreg.HKEY_LOCAL_MACHINE, winreg)
    user = LiveKeys(winreg.HKEY_CURRENT_USER, winreg)
    control = r"SYSTEM\CurrentControlSet"
    devices, truncated = usb_rows(machine, control, limit)
    rows = devices
    if module == "windows":
        rows = system_rows(machine, control) + software_rows(machine, limit, "SOFTWARE\\") + user_rows(user, limit) + devices
        path = r"SAM\SAM\Domains\Account\Users\Names"
        rows.extend(row("Local account", name, registry_path=path) for name in machine.keys(path)[:limit])
    warnings = ["Live results reflect the current Windows host and the startup account's permissions."]
    if machine.access_denied or user.access_denied:
        warnings.append("Windows denied read access to one or more Registry locations.")
    if truncated:
        warnings.append(f"USB enumeration reached the {limit}-device limit.")
    return {"rows": rows, "warnings": warnings}
