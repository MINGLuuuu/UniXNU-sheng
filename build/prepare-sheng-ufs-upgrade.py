"""Prepare the pinned sheng UFS driver for an existing unixnu partition."""
from hashlib import sha256
from pathlib import Path
import subprocess


DRIVER = 'd9cdb02ce0f9a601224612cbbc791dc71c101801'
HEADER = 'a188e7886917d5b8e02f6e7dbab648f5b6ca798584557f1216f5abfcdde67ea9'


def adapt(source):
    if sha256(source).hexdigest() != HEADER:
        raise ValueError('Expected the unmodified v1.0.2 RootLayout.h')
    for old, new in [
        (b'static const char wanted[] = "userdata";', b'static const char wanted[] = "unixnu";'),
        (b'"duplicate userdata partition"', b'"duplicate unixnu partition"'),
        (b'"no userdata partition"', b'"no unixnu partition"'),
        (b'"userdata first block read"', b'"unixnu first block read"'),
        (b'partition named "userdata"', b'partition named "unixnu"'),
        (b'the userdata partition', b'the unixnu partition'),
    ]:
        if source.count(old) != 1:
            raise ValueError('Unexpected UFS partition selector')
        source = source.replace(old, new)
    return source


if __name__ == '__main__':
    ufs = Path(__file__).resolve().parents[1] / 'device' / 'drivers' / 'ShengUfs'
    if subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=ufs, text=True).strip() != DRIVER:
        raise SystemExit('Unexpected UFS revision')
    target = ufs / 'RootLayout.h'
    output = adapt(target.read_bytes())
    target.write_bytes(output)
    if target.read_bytes() != output:
        raise SystemExit('Failed UFS readback')
    print('Checked unixnu-only GPT selector', sha256(output).hexdigest())
