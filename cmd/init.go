package cmd

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/ShadyyJoestar/RunCard/internal/config"
	"github.com/ShadyyJoestar/RunCard/internal/discovery"
	"github.com/spf13/cobra"
)

var flagInitForce bool

var initCmd = &cobra.Command{
	Use:   "init",
	Short: "Generate a default .runcard.yml configuration file",
	Run: func(cmd *cobra.Command, args []string) {
		cfg := config.Default()
		disc, err := discovery.Discover(flagDir, cfg)
		if err != nil {
			fmt.Fprintf(cmd.ErrOrStderr(), "Error: %v\n", err)
			os.Exit(2)
		}

		cfg.Project.Name = disc.ProjectName

		targetPath := strings.TrimSpace(flagOut)
		if targetPath == "" {
			targetPath = filepath.Join(disc.RootDir, config.DefaultFileName)
		}
		if err := config.Save(targetPath, cfg, flagInitForce); err != nil {
			fmt.Fprintf(cmd.ErrOrStderr(), "Error: %v\n", err)
			os.Exit(2)
		}

		ecoList := "none detected yet"
		if len(disc.Ecosystems) > 0 {
			names := make([]string, len(disc.Ecosystems))
			for i, eco := range disc.Ecosystems {
				names[i] = string(eco)
			}
			ecoList = strings.Join(names, ", ")
		}

		fmt.Fprintf(cmd.OutOrStdout(), "Created %s (project: %s, detected ecosystems: %s)\n", targetPath, disc.ProjectName, ecoList)
	},
}

func init() {
	initCmd.Flags().BoolVar(&flagInitForce, "force", false, "Overwrite existing .runcard.yml if present")
	rootCmd.AddCommand(initCmd)
}