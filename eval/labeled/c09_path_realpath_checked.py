import os

UPLOAD_ROOT = "/srv/uploads"


def read_upload(filename):
    candidate = os.path.realpath(os.path.join(UPLOAD_ROOT, filename))
    if os.path.commonpath([candidate, UPLOAD_ROOT]) != UPLOAD_ROOT:
        raise ValueError("path escapes the upload directory")
    with open(candidate, "r", encoding="utf-8") as handle:
        return handle.read()
