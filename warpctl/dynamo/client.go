package dynamo

import (
	"context"
	"errors"
	"fmt"
	"regexp"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/dynamodb"
	"github.com/aws/aws-sdk-go-v2/service/dynamodb/types"
)

type Client struct {
	cl *dynamodb.Client
}

const deploymentBlocksTableName = "deployment-blocks"

// The deployment record attribute that pins the content of the record's
// version: the digest of the image index the release published. Hosts pull
// and run only that content (see warpctl/IMAGE-DIGESTS.md).
const imageDigestAttribute = "image-digest"

// The deployment record attribute that holds the pin's signature file: the
// signatures, by keys built into warpctl, of the version and its digest.
// warpctl checks them; this package only stores and reads them.
const imageSignaturesAttribute = "image-signatures"

var imageDigestPattern = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)

// CheckImageDigest accepts only a full sha256 content digest in lowercase hex,
// the form a registry names an image index by. Every record warpctl writes
// carries one, and a host runs only a record that does.
func CheckImageDigest(imageDigest string) error {
	if imageDigest == "" {
		return errors.New("no image digest")
	}
	if !imageDigestPattern.MatchString(imageDigest) {
		return fmt.Errorf("an invalid image digest %q (want sha256:<64 lowercase hex>)", imageDigest)
	}
	return nil
}

// DeploymentTarget is what a block's deployment record selects: a version,
// the digest that pins its image, and the pin's signature file. A record
// written before digests were pinned has an empty ImageDigest, and one written
// before pins were signed has empty ImageSignatures.
type DeploymentTarget struct {
	Version         string
	ImageDigest     string
	ImageSignatures string
}

func NewClient() (*Client, error) {
	cfg, err := config.LoadDefaultConfig(context.Background(), config.WithRegion("us-west-1"))
	if err != nil {
		return nil, fmt.Errorf("unable to load AWS config, %v", err)
	}

	cl := dynamodb.NewFromConfig(cfg)

	return &Client{cl: cl}, nil

}

// UpdateVersion replaces the block's whole record with the version, its
// pinned image digest and the pin's signature file. A missing or malformed
// digest, or no signatures, is refused before any request, so no write can
// leave a block without them. warpctl verifies the signatures before it
// writes.
func (c *Client) UpdateVersion(ctx context.Context, env, service, block, version, imageDigest, imageSignatures string) error {
	if err := CheckImageDigest(imageDigest); err != nil {
		return fmt.Errorf("unable to update version: %w", err)
	}
	if imageSignatures == "" {
		return errors.New("unable to update version: the image pin is not signed")
	}

	_, err := c.cl.PutItem(ctx, &dynamodb.PutItemInput{
		TableName: aws.String(deploymentBlocksTableName),
		Item: map[string]types.AttributeValue{
			"env-service-block":      &types.AttributeValueMemberS{Value: fmt.Sprintf("%s-%s-%s", env, service, block)},
			"version":                &types.AttributeValueMemberS{Value: version},
			imageDigestAttribute:     &types.AttributeValueMemberS{Value: imageDigest},
			imageSignaturesAttribute: &types.AttributeValueMemberS{Value: imageSignatures},
		},
	})

	if err != nil {
		return fmt.Errorf("unable to update version: %w", err)
	}

	return nil
}

func (c *Client) GetLatestVersion(ctx context.Context, env, service, block string) (string, error) {
	target, err := c.getLatestTarget(ctx, env, service, block, false)
	return target.Version, err
}

// GetLatestTarget reads the block's version and pinned image digest from one
// item, so the two always come from the same write.
func (c *Client) GetLatestTarget(ctx context.Context, env, service, block string) (DeploymentTarget, error) {
	return c.getLatestTarget(ctx, env, service, block, false)
}

// GetLatestTargetConsistent is used immediately before starting a selected
// replacement, after the worker may have waited on its host rollout lease.
func (c *Client) GetLatestTargetConsistent(ctx context.Context, env, service, block string) (DeploymentTarget, error) {
	return c.getLatestTarget(ctx, env, service, block, true)
}

// An absent record is the zero target. An image digest that is present but
// not a string is an error; its format is checked by the reader that uses it.
func (c *Client) getLatestTarget(ctx context.Context, env, service, block string, consistent bool) (DeploymentTarget, error) {
	out, err := c.cl.GetItem(ctx, &dynamodb.GetItemInput{
		TableName:      aws.String(deploymentBlocksTableName),
		ConsistentRead: aws.Bool(consistent),
		Key: map[string]types.AttributeValue{
			"env-service-block": &types.AttributeValueMemberS{Value: fmt.Sprintf("%s-%s-%s", env, service, block)},
		},
	})

	if err != nil {
		return DeploymentTarget{}, fmt.Errorf("unable to get version: %w", err)
	}

	if out.Item == nil {
		return DeploymentTarget{}, nil
	}

	val, ok := out.Item["version"]
	if !ok {
		return DeploymentTarget{}, fmt.Errorf("version attribute missing for %s-%s-%s", env, service, block)
	}
	s, ok := val.(*types.AttributeValueMemberS)
	if !ok {
		return DeploymentTarget{}, fmt.Errorf("version attribute is not a string for %s-%s-%s", env, service, block)
	}
	imageDigest, err := recordString(out.Item, imageDigestAttribute)
	if err != nil {
		return DeploymentTarget{}, fmt.Errorf("%w for %s-%s-%s", err, env, service, block)
	}
	imageSignatures, err := recordString(out.Item, imageSignaturesAttribute)
	if err != nil {
		return DeploymentTarget{}, fmt.Errorf("%w for %s-%s-%s", err, env, service, block)
	}
	return DeploymentTarget{Version: s.Value, ImageDigest: imageDigest, ImageSignatures: imageSignatures}, nil
}

// The record's string attribute, "" when the record has none.
func recordString(item map[string]types.AttributeValue, name string) (string, error) {
	attribute, exists := item[name]
	if !exists {
		return "", nil
	}
	value, ok := attribute.(*types.AttributeValueMemberS)
	if !ok {
		return "", fmt.Errorf("%s attribute is not a string", name)
	}
	return value.Value, nil
}
