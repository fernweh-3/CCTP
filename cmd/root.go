package cmd

import (
	"os"

	"github.com/spf13/cobra"
)

var rootCmd = &cobra.Command{
	Use:   "cctp",
	Short: "CCTP - Chaincode Testing Platform",
	Long:  `CCTP is a tool for generating tests for Hyperledger Fabric chaincode.`,
}

func init() {
	// Add subcommands
	rootCmd.AddCommand(FuzzCmd())
}

func Execute() {
	if err := rootCmd.Execute(); err != nil {
		os.Exit(1)
	}
}
