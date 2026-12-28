package dynamo

import (
	"context"
	"fmt"
	"strconv"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/dynamodb"
	"github.com/aws/aws-sdk-go-v2/service/dynamodb/types"
)

// The live switches of an env (the switches package) are one more item of the
// table that holds the deployed versions, under a key no service block has: a
// service of that name would need a block called live-switches.
func switchesKey(env string) map[string]types.AttributeValue {
	return map[string]types.AttributeValue{
		"env-service-block": &types.AttributeValueMemberS{Value: env + "-live-switches"},
	}
}

// GetSwitches is the env's file of live switches, nil when nothing was sent.
func (c *Client) GetSwitches(ctx context.Context, env string) ([]byte, error) {
	out, err := c.cl.GetItem(ctx, &dynamodb.GetItemInput{
		TableName:      aws.String(deploymentBlocksTableName),
		ConsistentRead: aws.Bool(true),
		Key:            switchesKey(env),
	})
	if err != nil {
		return nil, fmt.Errorf("unable to get the live switches: %w", err)
	}
	if out.Item == nil {
		return nil, nil
	}
	file, ok := out.Item["file"].(*types.AttributeValueMemberS)
	if !ok {
		return nil, fmt.Errorf("the item of %s's live switches has no file", env)
	}
	return []byte(file.Value), nil
}

// PutSwitches replaces the env's file only while the table still holds
// previousRevision, 0 for none, so of two people who send at once one is told.
func (c *Client) PutSwitches(ctx context.Context, env string, data []byte, revision int64, previousRevision int64) error {
	item := switchesKey(env)
	item["file"] = &types.AttributeValueMemberS{Value: string(data)}
	item["revision"] = &types.AttributeValueMemberN{Value: strconv.FormatInt(revision, 10)}
	input := &dynamodb.PutItemInput{
		TableName:                aws.String(deploymentBlocksTableName),
		Item:                     item,
		ConditionExpression:      aws.String("attribute_not_exists(#key)"),
		ExpressionAttributeNames: map[string]string{"#key": "env-service-block"},
	}
	if previousRevision != 0 {
		input.ConditionExpression = aws.String("#revision = :previous")
		input.ExpressionAttributeNames = map[string]string{"#revision": "revision"}
		input.ExpressionAttributeValues = map[string]types.AttributeValue{
			":previous": &types.AttributeValueMemberN{Value: strconv.FormatInt(previousRevision, 10)},
		}
	}
	if _, err := c.cl.PutItem(ctx, input); err != nil {
		return fmt.Errorf("unable to send the live switches: %w", err)
	}
	return nil
}
