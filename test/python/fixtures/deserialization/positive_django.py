import pickle
import torch


def load_pickle_view(request):
    payload = request.body
    return pickle.loads(payload)


def load_torch_view(request):
    model_path = request.POST["path"]
    return torch.load(model_path)
