# CCTP - Chaincode Test Generation Pipeline

CCTP (**Chaincode Test Generation Pipeline**) is a command-line tool for **Hyperledger Fabric chaincode**.  
It analyzes Go-based chaincode with **Abstract Syntax Tree (AST)** and **Static Single Assignment (SSA)**, then **automatically generates fuzz tests** with mocks and assertions.

## Features
- Extracts chaincode method signatures and control paths
- Analyzes `ChaincodeStubInterface` dependencies
- Automatically generates fuzz test drivers

---

## Installation

1. Clone the repository and make sure you have Go 1.21+ installed.

2. In the root directory of the repository, install dependencies:

```bash
go mod tidy
```
3. Build the tool to use:
```bash
go build
```
---
## Usage
To Run the tool for generating tests, you can use `-s` to specify the source file. Make sure you have dependencies installed for the source module, so that the static analysis can be performed correctly.

```bash
./cctp fuzz -s /path/to/chaincode/smart_contract.go
```
You can also specify an output directory for the generated tests with `-o`. If not specified, the tests will be generated in the same directory as the source file.
```bash
./cctp fuzz -s /path/to/chaincode/smart_contract.go -o /path/to/output/directory
```

This will generate fuzz tests for the specified smart contract as well as a mock stubs generation file in the output directory. Run `go generate` in the output directory to generate the mock stubs used in test and `go test` to run the tests.