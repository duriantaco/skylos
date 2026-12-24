from base import CommentSerializer, TicketSerializer


class TicketDetailSerializer(TicketSerializer):
    comments = CommentSerializer(many=True, read_only=True)
    leftover_limit = 20

    class Meta(TicketSerializer.Meta):
        fields = (*TicketSerializer.Meta.fields, "comments")


class TicketDigest:
    pinned = CommentSerializer(many=True)


print(TicketDetailSerializer().data, TicketDigest)
