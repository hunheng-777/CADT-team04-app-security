"""Helpers that run Pydantic validation on the request body / query string."""

from flask import request

from .responses import ApiError


def parse_json(model):
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        raise ApiError(400, "INVALID_INPUT", "A JSON object body is required.")
    return model.model_validate(data)


def parse_query(model):
    return model.model_validate(request.args.to_dict())
