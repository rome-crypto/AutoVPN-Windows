import hashlib
import pathlib
import shutil
import sys
import urllib.request
import zipfile

root = pathlib.Path(__file__).parent.resolve()
src = pathlib.Path(sys.argv[1]).resolve()
src.mkdir(exist_ok=True)
dest = root / "dist"
dest.mkdir(exist_ok=True)
files = {
    "python.zip": (
        "https://www.python.org/ftp/python/3.13.12/python-3.13.12-embed-amd64.zip",
        "76f238f606250c87c6beac75dccd35ee99070a13490555936abb6cb64ecce3d0",
    ),
    "sing-box.zip": (
        "https://github.com/SagerNet/sing-box/releases/download/v1.14.9/sing-box-1.14.9-windows-amd64.zip",
        "51fe912f6b357aca1863a747e9e521603c922fdc1557eecbef5f1271186c76f1",
    ),
    "xray.zip": (
        "https://github.com/XTLS/Xray-core/releases/download/v26.11.9/Xray-windows-64.zip",
        "1262522266337b824f07beb8e1375786b437683b3890105469088f8e17e0a69d",
    ),
    "pillow-13.0.0-cp313-cp313-win_amd64.whl": (
        "",
        "9dda0788a9932776a75d8bcc020076edc308ce2508b51f6739a45e3158b3fc42",
    ),
    "pystray-0.19.5-py2.py3-none-any.whl": (
        "",
        "a0c2229d02cf87207297c22d86ffc57c86c227517b038c0d3c59df79295ac617",
    ),
    "six-1.17.0-py2.py3-none-any.whl": (
        "",
        "4721f391ed90541fddacab5acf947aa0d3dc7d27b2e1e8eda2be8970586c3274",
    ),
}
for file, (url, digest) in files.items():
    path = src / file
    if not path.exists() and url:
        urllib.request.urlretrieve(url, path)
    if hashlib.sha256(path.read_bytes()).hexdigest() != digest:
        raise ValueError(file)
    with zipfile.ZipFile(path) as z:
        if file in ("sing-box.zip", "xray.zip"):
            for entry in z.namelist():
                name = pathlib.Path(entry).name
                if name in ("sing-box.exe", "xray.exe", "libcronet.dll", "LICENSE"):
                    if name == "LICENSE":
                        name += "-" + path.stem
                    (dest / name).write_bytes(z.read(entry))
        else:
            z.extractall(dest)
shutil.copy(root / "app" / "github-git.txt", dest)
for name in ("geoip-ru", "geosite-category-ru", "geosite-steam", "geosite-github"):
    path = src / (name + ".srs")
    if not path.exists():
        urllib.request.urlretrieve(
            f"https://raw.githubusercontent.com/SagerNet/sing-{name.split('-')[0]}/rule-set/{name}.srs",
            path,
        )
    shutil.copy(path, dest)
for script in (root / "app").glob("*.py"):
    shutil.copy(script, dest)
