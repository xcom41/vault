from fastapi import Request

def flash(request: Request, message: str, category: str = "info"):
    if "flash" not in request.session:
        request.session["flash"] = []
    request.session["flash"].append({"message": message, "category": category})

def pop_flashed_messages(request: Request) -> list:
    return request.session.pop("flash", [])