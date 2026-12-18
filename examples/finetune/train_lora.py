"""Starter LoRA SFT / DPO fine-tuning script for OpenRemedy exported trajectory datasets.

Usage:
    pip install transformers datasets peft trl accelerate bitsandbytes
    openremedy export-dataset --input trajectories/runs.jsonl --format sft --output sft.jsonl
    python examples/finetune/train_lora.py --mode sft --dataset sft.jsonl --model Qwen/Qwen2.5-Coder-7B-Instruct --output ./adapters/openremedy-sft
"""

from __future__ import annotations

import argparse
from pathlib import Path


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Fine-tune a coding LLM on OpenRemedy trajectories via LoRA.")
    parser.add_argument("--mode", choices=("sft", "dpo"), default="sft", help="Training objective: sft or dpo")
    parser.add_argument("--dataset", type=Path, required=True, help="JSONL file from `openremedy export-dataset`")
    parser.add_argument("--model", type=str, default="Qwen/Qwen2.5-Coder-7B-Instruct", help="Base HuggingFace model")
    parser.add_argument("--output", type=Path, default=Path("./adapters/openremedy-lora"), help="Output adapter dir")
    parser.add_argument("--epochs", type=int, default=3)
    parser.add_argument("--lr", type=float, default=2e-4)
    parser.add_argument("--lora-r", type=int, default=16)
    parser.add_argument("--batch-size", type=int, default=2)
    return parser.parse_args()


def main() -> None:
    args = parse_args()
    from datasets import load_dataset
    from peft import LoraConfig
    from transformers import AutoModelForCausalLM, AutoTokenizer
    from trl import DPOConfig, DPOTrainer, SFTConfig, SFTTrainer

    dataset = load_dataset("json", data_files=str(args.dataset), split="train")
    tokenizer = AutoTokenizer.from_pretrained(args.model)
    if tokenizer.pad_token is None:
        tokenizer.pad_token = tokenizer.eos_token

    model = AutoModelForCausalLM.from_pretrained(args.model, device_map="auto")
    peft_cfg = LoraConfig(
        r=args.lora_r,
        lora_alpha=args.lora_r * 2,
        lora_dropout=0.05,
        bias="none",
        task_type="CAUSAL_LM",
        target_modules=["q_proj", "k_proj", "v_proj", "o_proj"],
    )

    args.output.mkdir(parents=True, exist_ok=True)
    if args.mode == "dpo":
        trainer = DPOTrainer(
            model=model,
            args=DPOConfig(
                output_dir=str(args.output),
                num_train_epochs=args.epochs,
                learning_rate=args.lr,
                per_device_train_batch_size=args.batch_size,
                logging_steps=5,
                save_strategy="epoch",
            ),
            train_dataset=dataset,
            processing_class=tokenizer,
            peft_config=peft_cfg,
        )
    else:
        trainer = SFTTrainer(
            model=model,
            args=SFTConfig(
                output_dir=str(args.output),
                num_train_epochs=args.epochs,
                learning_rate=args.lr,
                per_device_train_batch_size=args.batch_size,
                logging_steps=5,
                save_strategy="epoch",
            ),
            train_dataset=dataset,
            processing_class=tokenizer,
            peft_config=peft_cfg,
        )

    trainer.train()
    trainer.save_model(str(args.output))
    tokenizer.save_pretrained(str(args.output))
    print(f"Saved LoRA adapter to {args.output}")


if __name__ == "__main__":
    main()
