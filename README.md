# 🌳 Genealogy System

A Python implementation of a family tree (genealogy) system using **tree data structures** and **SHA-256 hashing** for person identification.

This project provides a complete genealogy management system with operations like adding family members, finding relatives, checking ancestry, and computing distances between individuals — all secured with cryptographic hashing.

---

## ✨ Features

- 🏠 **Family tree management** — add, find, and delete individuals
- 🔗 **Parent-child relationships** — build family hierarchies
- 👨‍👩‍👧 **Sibling detection** — check if two people share parents
- 🔍 **Ancestor checking** — determine if someone is an ancestor
- 🧮 **Common ancestor** — find the nearest common ancestor
- 📏 **Distance calculation** — compute relationship distance
- 🔐 **SHA-256 hashing** — secure person identification (implemented from scratch)
- 📊 **Interactive CLI** — menu-driven interface

---

## 🛠️ Tech Stack

| Category | Technologies |
|----------|-------------|
| Language | Python 3.10+ |
| Cryptography | SHA-256 (custom implementation) |
| Data Structures | Tree, Linked List |
| Interface | CLI (text-based) |

---

## 📁 Project Structure

```
Genealogy-System/
│
├── src/
│   └── genealogy.py         # Main genealogy system with SHA-256
│
├── .gitignore
├── README.md                # English documentation
└── README_fa.md             # فارسی مستندات
```

---

## 🚀 Getting Started

### Prerequisites

- Python 3.10 or higher

### Running

```bash
python src/genealogy.py
```

---

## 🔬 How It Works

### SHA-256 Hashing
The project implements SHA-256 from scratch (no external libraries) for secure person identification. Each person's name is hashed to create a unique identifier.

### Tree Structure
```
Root Ancestor
├── Child 1
│   ├── Grandchild 1
│   └── Grandchild 2
└── Child 2
    └── Grandchild 3
```

### Available Operations

| # | Operation | Description |
|---|-----------|-------------|
| 1 | Insert | Add a new person with optional parent |
| 2 | Size | Get total number of individuals |
| 3 | Find | Search for a person by name |
| 4 | Delete | Remove a person from the tree |
| 5 | Ancestor Check | Check if person A is ancestor of B |
| 6 | Sibling Check | Check if two people are siblings |
| 7 | Long Relatives | Check if two people are distantly related |
| 8 | Common Ancestor | Find nearest common ancestor |
| 9 | Farthest Descendant | Find deepest leaf from a person |
| 10 | Most Distant | Find two farthest people in tree |

---

## 📚 Educational Purpose

This project was developed to practice:
- Tree data structures in Python
- SHA-256 cryptographic hashing implementation
- Recursive tree traversal algorithms
- Interactive CLI application design

---

## 👤 Author

**Mohammad Hosain Nazari**
Computer Science Student
Iran University of Science and Technology

---

## 📄 License

This project is for educational purposes.
