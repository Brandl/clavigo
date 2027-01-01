package client

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"time"

	"github.com/Brandl/clavigo/internal/credential"
	"github.com/Brandl/clavigo/internal/grant"
)

var errGrant = errors.New("cannot verify the operation, paired machine or grant authority; check clavigo access list")

func pairedClient(i grant.Identity) (grant.Client, error) {
	pin, err := AuthorityPin()
	if err != nil || i.Pin() != pin {
		return grant.Client{}, errGrant
	}
	file := os.Getenv("CLAVIGO_MACHINE_FILE")
	pair, err := machineCertificate(file)
	if err != nil {
		return grant.Client{}, errGrant
	}
	bound, err := grant.VerifyCertificate(pair.Leaf)
	if err != nil {
		return grant.Client{}, errGrant
	}
	raw, err := credential.ReadPrivate(filepath.Join(filepath.Dir(file), "recipient.key"))
	if err != nil {
		return grant.Client{}, errGrant
	}
	defer clear(raw)
	key, err := grant.Private(raw, bound)
	if err != nil {
		return grant.Client{}, errGrant
	}
	return grant.Client{Issuer: i.Issuer, Key: key, Recipient: grant.Recipient{Client: bound, Server: i.Executor, Machine: pair.Leaf.Subject.CommonName}}, nil
}

func (e Endpoint) borrowPaired(name string) ([]byte, error) {
	if _, err := AuthorityPin(); err != nil {
		return nil, err
	}
	token, err := clientToken()
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	id := rand.Text()
	resp, err := e.send(ctx, token, http.MethodPost, "/borrow/"+name+"/"+id, nil)
	if err != nil {
		return nil, errors.New("borrow outcome unknown; inspect audit before retrying")
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("borrow refused: %s; check clavigo access list", resp.Status)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, 256<<10))
	defer clear(data)
	var release grant.Release
	if err != nil || json.Unmarshal(data, &release) != nil || release.Delivery.Ticket.Policy().Request.Resource != name {
		return nil, errGrant
	}
	defer clear(release.Delivery.Inner)
	c, err := pairedClient(release.Identity)
	if err != nil {
		return nil, err
	}
	value, err := c.Receive(release.Delivery.Ticket.Operation(id), release.Delivery, time.Now())
	if err != nil {
		return nil, errGrant
	}
	return value, nil
}

func (e Endpoint) dispatch(ctx context.Context, token string, u *url.URL, method string, body []byte, resp *http.Response) (*http.Response, error) {
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	var offer grant.Offer
	if err != nil || json.Unmarshal(data, &offer) != nil {
		return nil, errGrant
	}
	c, err := pairedClient(offer.Identity)
	if err != nil {
		return nil, err
	}
	q := offer.Ticket.Policy().Request
	if !credential.ValidName(q.Resource) || (u.Host != q.Resource && q.Origin != "https://"+u.Host) || q.Method != method || q.Path != u.Path {
		return nil, errGrant
	}
	op := offer.Ticket.Operation(rand.Text())
	inner, err := c.Contribute(op, offer.Ticket, time.Now())
	if err != nil {
		return nil, errGrant
	}
	defer clear(inner)
	packet, err := json.Marshal(grant.Dispatch{Operation: op, Inner: inner, Body: body})
	if err != nil {
		return nil, err
	}
	defer clear(packet)
	return e.send(ctx, token, http.MethodPost, "/execute/"+q.Resource, bytes.NewReader(packet))
}
