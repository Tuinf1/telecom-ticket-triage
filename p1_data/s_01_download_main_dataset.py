from pathlib import Path
from huggingface_hub import hf_hub_download


# https://huggingface.co/datasets/talkmap/telecom-conversation-corpus/tree/main

def download_dataset() -> list[Path]:
    dataset_dir = Path("data/original_dataset")
    dataset_dir.mkdir(parents=True, exist_ok=True)

    filenames = [
        "telecom_200k.csv",
        "telecom_corpus_supplimental.csv",
    ]

    dataset_paths = []

    for filename in filenames:
        dataset_path = dataset_dir / filename

        if dataset_path.is_file():
            print(f"Файл уже существует: {dataset_path}")
        else:
            downloaded_path = hf_hub_download(
                repo_id="talkmap/telecom-conversation-corpus",
                filename=filename,
                repo_type="dataset",
                local_dir=dataset_dir,
            )
            dataset_path = Path(downloaded_path)
            print(f"Файл скачан: {dataset_path}")

        dataset_paths.append(dataset_path)

    return dataset_paths


dataset_paths = download_dataset() 