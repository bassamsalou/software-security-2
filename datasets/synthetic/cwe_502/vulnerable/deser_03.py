import io
import pickle


def restore(payload: bytes):
    return pickle.Unpickler(io.BytesIO(payload)).load()


def decode_settings(payload: bytes):
    return restore(payload)
