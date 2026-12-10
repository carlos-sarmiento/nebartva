package config

import "errors"

// ValidateApprovalReaderServiceCredentials also applies to effective durable
// registrations and hydrated operator edits, not only startup YAML material.
func (c *Config) ValidateApprovalReaderServiceCredentials(services []ServiceConfig) error {
	for _, reader := range c.ApprovalReaders {
		for _, service := range services {
			if reader.Token != "" && reader.Token == service.ValidationCallbackToken {
				return errors.New("approval reader credential role conflict")
			}
			for _, token := range service.ServiceTokens {
				if reader.Token != "" && reader.Token == token {
					return errors.New("approval reader credential role conflict")
				}
			}
		}
	}
	return nil
}
