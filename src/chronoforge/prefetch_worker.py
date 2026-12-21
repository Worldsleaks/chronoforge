"""Isolated bounded MAM decompression; no network or execution of evidence."""
import sys
from pathlib import Path
from .xpress import unpack_mam,MAX_SIZE


def main():
    try:
        with Path(sys.argv[1]).open("rb") as f:
            data=f.read(MAX_SIZE+1)
        if len(data)>MAX_SIZE:
            raise ValueError("MAM input exceeds 64 MiB")
        output=unpack_mam(data)
        with Path(sys.argv[2]).open("xb") as f:
            f.write(output)
        return 0
    except (ValueError,OSError) as exc:
        print(str(exc)[:350],file=sys.stderr)
        return 1


if __name__=="__main__":
    raise SystemExit(main())
