package envelope

import "fmt"

// dataKeyAADPrefix names the AAD scheme for wrapped data keys. Like
// aadPrefix, it is never changed for an existing deployment.
const dataKeyAADPrefix = "aegisvlt/data-key/v1"

// Wrapped is a data key encrypted under the master key named by KeyID.
type Wrapped struct {
	KeyID string
	Blob  []byte
}

// MasterKeys wraps and unwraps data keys. A wrapped key is bound to its
// environment, so it cannot be used for another one.
type MasterKeys interface {
	// ActiveID returns the ID of the key that Wrap uses.
	ActiveID() string
	// Has reports whether the key with this ID can unwrap.
	Has(id string) bool
	Wrap(dataKey []byte, environmentID string) (Wrapped, error)
	// Unwrap returns UnknownKeyError if the master key is not loaded, and
	// ErrDecrypt if the blob does not open.
	Unwrap(w Wrapped, environmentID string) ([]byte, error)
}

// UnknownKeyError reports a data key wrapped by a master key that is not
// loaded.
type UnknownKeyError struct {
	KeyID string
}

func (e UnknownKeyError) Error() string {
	return fmt.Sprintf("aegisvlt: master key %q is not loaded", e.KeyID)
}

// localKeys implements MasterKeys with keys held in memory.
type localKeys struct {
	activeID string
	keys     map[string][]byte
}

func (k *localKeys) ActiveID() string { return k.activeID }

func (k *localKeys) Has(id string) bool {
	_, ok := k.keys[id]
	return ok
}

func (k *localKeys) Wrap(dataKey []byte, environmentID string) (Wrapped, error) {
	blob, err := Seal(k.keys[k.activeID], dataKey, dataKeyAAD(environmentID))
	if err != nil {
		return Wrapped{}, err
	}
	return Wrapped{KeyID: k.activeID, Blob: blob}, nil
}

func (k *localKeys) Unwrap(w Wrapped, environmentID string) ([]byte, error) {
	key, ok := k.keys[w.KeyID]
	if !ok {
		return nil, UnknownKeyError{KeyID: w.KeyID}
	}
	return Open(key, w.Blob, dataKeyAAD(environmentID))
}

func dataKeyAAD(environmentID string) []byte {
	return appendField([]byte(dataKeyAADPrefix), environmentID)
}
