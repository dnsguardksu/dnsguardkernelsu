package main

// Stand-in: Oblivious DoH is left out, see crypto.go.

type ODoHTargetConfig struct{}

type ODoHQuery struct{ odohMessage []byte }

func parseODoHTargetConfigs([]byte) ([]ODoHTargetConfig, error) { return nil, errNoDNSCrypt }

func (ODoHTargetConfig) encryptQuery([]byte) (ODoHQuery, error) { return ODoHQuery{}, errNoDNSCrypt }

func (ODoHQuery) decryptResponse([]byte) ([]byte, error) { return nil, errNoDNSCrypt }
