package com.amnabd.nabdbot.ui.screens

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.rounded.Send
import androidx.compose.material.icons.rounded.CheckCircle
import androidx.compose.material.icons.rounded.Forum
import androidx.compose.material.icons.rounded.PlayArrow
import androidx.compose.material.icons.rounded.RadioButtonChecked
import androidx.compose.material.icons.rounded.RadioButtonUnchecked
import androidx.compose.material.icons.rounded.Stop
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.FilledIconButton
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButtonDefaults
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.semantics.selected
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.unit.dp
import com.amnabd.nabdbot.ui.theme.NabdbotSpacing
import com.amnabd.nabdbot.ui.theme.NabdbotTheme

private enum class ChatMode {
    DISCUSSION,
    EXECUTE
}

private enum class PlanStepStatus {
    DONE,
    ACTIVE,
    PENDING
}

private data class DemoMessage(
    val id: Int,
    val fromUser: Boolean,
    val textAr: String,
    val textEn: String
)

private data class DemoPlanStep(
    val id: Int,
    val titleAr: String,
    val titleEn: String,
    val status: PlanStepStatus
)

@Composable
fun ChatScreen(
    isRtl: Boolean,
    modifier: Modifier = Modifier
) {
    val colorScheme = MaterialTheme.colorScheme
    val extendedColors = NabdbotTheme.extendedColors

    var mode by remember { mutableStateOf(ChatMode.EXECUTE) }
    var isStopped by remember { mutableStateOf(false) }
    var inputText by remember { mutableStateOf("") }

    val demoMessages = remember {
        listOf(
            DemoMessage(
                id = 1,
                fromUser = true,
                textAr = "لخّص تقرير الربع الرابع وجهّز مسودة بريد لإرسالها إلى الفريق.",
                textEn = "Summarize the Q4 report and prepare a draft email for the team."
            ),
            DemoMessage(
                id = 2,
                fromUser = false,
                textAr = "تم إعداد الملخص التنفيذي. في وضع التنفيذ سأجهز المسودة ثم أطلب موافقتك الصريحة قبل الإرسال إلى team-updates@example.com.",
                textEn = "Executive summary ready. In Execute mode I will prepare the draft and request your explicit approval before sending to team-updates@example.com."
            )
        )
    }

    val planSteps = remember(isStopped) {
        listOf(
            DemoPlanStep(
                id = 1,
                titleAr = "قراءة مستند التقرير واستخلاص المؤشرات",
                titleEn = "Read report document and extract KPIs",
                status = PlanStepStatus.DONE
            ),
            DemoPlanStep(
                id = 2,
                titleAr = "صياغة مسودة البريد الإلكتروني بالعربية",
                titleEn = "Draft email summary",
                status = if (isStopped) PlanStepStatus.PENDING else PlanStepStatus.ACTIVE
            ),
            DemoPlanStep(
                id = 3,
                titleAr = "طلب بطاقة الموافقة النهائية قبل الإرسال",
                titleEn = "Request final approval card before sending",
                status = PlanStepStatus.PENDING
            )
        )
    }

    Column(
        modifier = modifier
            .fillMaxSize()
            .padding(horizontal = NabdbotSpacing.lg, vertical = NabdbotSpacing.md)
    ) {
        // Header + Discussion / Execute mode toggle
        Text(
            text = if (isRtl) "المحادثة والتنفيذ" else "Chat & Execute",
            style = MaterialTheme.typography.headlineLarge,
            color = colorScheme.onBackground
        )

        Spacer(modifier = Modifier.height(NabdbotSpacing.md))

        ModeToggleRow(
            mode = mode,
            isRtl = isRtl,
            onModeChange = {
                mode = it
                isStopped = false
            }
        )

        Spacer(modifier = Modifier.height(NabdbotSpacing.md))

        LazyColumn(
            modifier = Modifier
                .weight(1f)
                .fillMaxWidth(),
            verticalArrangement = Arrangement.spacedBy(NabdbotSpacing.md),
            contentPadding = PaddingValues(vertical = NabdbotSpacing.xs)
        ) {
            items(demoMessages, key = { it.id }) { message ->
                ChatBubble(
                    message = message,
                    isRtl = isRtl
                )
            }

            if (mode == ChatMode.EXECUTE) {
                item {
                    AgentPlanCard(
                        steps = planSteps,
                        isStopped = isStopped,
                        isRtl = isRtl,
                        onStopClick = { isStopped = true },
                        onResumeClick = { isStopped = false },
                        pulseTeal = extendedColors.pulseTeal,
                        successColor = extendedColors.success
                    )
                }
            }
        }

        Spacer(modifier = Modifier.height(NabdbotSpacing.sm))

        // Message input row
        Row(
            modifier = Modifier.fillMaxWidth(),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(NabdbotSpacing.sm)
        ) {
            OutlinedTextField(
                value = inputText,
                onValueChange = { inputText = it },
                placeholder = {
                    Text(
                        text = if (isRtl) "اكتب رسالتك أو مهمتك..." else "Type a message or task...",
                        style = MaterialTheme.typography.bodyMedium
                    )
                },
                shape = RoundedCornerShape(24.dp),
                singleLine = true,
                modifier = Modifier
                    .weight(1f)
                    .heightIn(min = NabdbotSpacing.minTouchTarget)
            )
            FilledIconButton(
                onClick = { inputText = "" },
                colors = IconButtonDefaults.filledIconButtonColors(
                    containerColor = colorScheme.primary,
                    contentColor = colorScheme.onPrimary
                ),
                modifier = Modifier.size(NabdbotSpacing.minTouchTarget)
            ) {
                Icon(
                    imageVector = Icons.AutoMirrored.Rounded.Send,
                    contentDescription = if (isRtl) "إرسال" else "Send"
                )
            }
        }
    }
}

@Composable
private fun ModeToggleRow(
    mode: ChatMode,
    isRtl: Boolean,
    onModeChange: (ChatMode) -> Unit
) {
    val colorScheme = MaterialTheme.colorScheme

    Surface(
        shape = RoundedCornerShape(999.dp),
        color = colorScheme.surfaceContainer,
        border = BorderStroke(1.dp, colorScheme.outlineVariant),
        modifier = Modifier.fillMaxWidth()
    ) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(NabdbotSpacing.xs),
            horizontalArrangement = Arrangement.spacedBy(NabdbotSpacing.xs)
        ) {
            ModePillButton(
                label = if (isRtl) "نقاش" else "Discussion",
                icon = Icons.Rounded.Forum,
                selected = mode == ChatMode.DISCUSSION,
                onClick = { onModeChange(ChatMode.DISCUSSION) },
                modifier = Modifier.weight(1f)
            )
            ModePillButton(
                label = if (isRtl) "تنفيذ" else "Execute",
                icon = Icons.Rounded.PlayArrow,
                selected = mode == ChatMode.EXECUTE,
                onClick = { onModeChange(ChatMode.EXECUTE) },
                modifier = Modifier.weight(1f)
            )
        }
    }
}

@Composable
private fun ModePillButton(
    label: String,
    icon: androidx.compose.ui.graphics.vector.ImageVector,
    selected: Boolean,
    onClick: () -> Unit,
    modifier: Modifier = Modifier
) {
    val colorScheme = MaterialTheme.colorScheme
    Surface(
        onClick = onClick,
        shape = RoundedCornerShape(999.dp),
        color = if (selected) colorScheme.primaryContainer else colorScheme.surfaceContainer,
        contentColor = if (selected) colorScheme.onPrimaryContainer else colorScheme.onSurfaceVariant,
        modifier = modifier
            .heightIn(min = NabdbotSpacing.minTouchTarget)
            .semantics { this.selected = selected }
    ) {
        Row(
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.Center,
            modifier = Modifier.padding(horizontal = NabdbotSpacing.md, vertical = NabdbotSpacing.sm)
        ) {
            Icon(imageVector = icon, contentDescription = null, modifier = Modifier.size(18.dp))
            Spacer(modifier = Modifier.width(NabdbotSpacing.sm))
            Text(text = label, style = MaterialTheme.typography.labelLarge)
        }
    }
}

@Composable
private fun ChatBubble(
    message: DemoMessage,
    isRtl: Boolean
) {
    val colorScheme = MaterialTheme.colorScheme
    val containerColor = if (message.fromUser) {
        colorScheme.primaryContainer
    } else {
        colorScheme.surfaceContainerLow
    }
    val contentColor = if (message.fromUser) {
        colorScheme.onPrimaryContainer
    } else {
        colorScheme.onSurface
    }

    Row(
        modifier = Modifier.fillMaxWidth(),
        horizontalArrangement = if (message.fromUser) Arrangement.End else Arrangement.Start
    ) {
        Surface(
            shape = MaterialTheme.shapes.extraLarge,
            color = containerColor,
            contentColor = contentColor,
            modifier = Modifier.fillMaxWidth(0.88f)
        ) {
            Text(
                text = if (isRtl) message.textAr else message.textEn,
                style = MaterialTheme.typography.bodyLarge,
                modifier = Modifier.padding(NabdbotSpacing.lg)
            )
        }
    }
}

@Composable
private fun AgentPlanCard(
    steps: List<DemoPlanStep>,
    isStopped: Boolean,
    isRtl: Boolean,
    onStopClick: () -> Unit,
    onResumeClick: () -> Unit,
    pulseTeal: androidx.compose.ui.graphics.Color,
    successColor: androidx.compose.ui.graphics.Color
) {
    val colorScheme = MaterialTheme.colorScheme

    Surface(
        shape = MaterialTheme.shapes.extraLarge,
        color = colorScheme.surfaceContainerHigh,
        border = BorderStroke(1.dp, colorScheme.outlineVariant),
        modifier = Modifier.fillMaxWidth()
    ) {
        Column(
            modifier = Modifier.padding(NabdbotSpacing.lg),
            verticalArrangement = Arrangement.spacedBy(NabdbotSpacing.md)
        ) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Text(
                    text = if (isRtl) "خطة الوكيل النشطة" else "Active Agent Plan",
                    style = MaterialTheme.typography.titleMedium,
                    color = colorScheme.onSurface
                )
                Surface(
                    shape = RoundedCornerShape(999.dp),
                    color = if (isStopped) colorScheme.errorContainer else colorScheme.secondaryContainer
                ) {
                    Text(
                        text = if (isStopped) {
                            if (isRtl) "متوقف" else "Stopped"
                        } else {
                            if (isRtl) "قيد التنفيذ" else "Running"
                        },
                        style = MaterialTheme.typography.labelMedium,
                        color = if (isStopped) colorScheme.onErrorContainer else colorScheme.onSecondaryContainer,
                        modifier = Modifier.padding(horizontal = 12.dp, vertical = 4.dp)
                    )
                }
            }

            steps.forEach { step ->
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(NabdbotSpacing.sm)
                ) {
                    val (icon, tint) = when (step.status) {
                        PlanStepStatus.DONE -> Icons.Rounded.CheckCircle to successColor
                        PlanStepStatus.ACTIVE -> Icons.Rounded.RadioButtonChecked to pulseTeal
                        PlanStepStatus.PENDING -> Icons.Rounded.RadioButtonUnchecked to colorScheme.onSurfaceVariant
                    }
                    Icon(
                        imageVector = icon,
                        contentDescription = null,
                        tint = tint,
                        modifier = Modifier.size(20.dp)
                    )
                    Text(
                        text = if (isRtl) step.titleAr else step.titleEn,
                        style = MaterialTheme.typography.bodyMedium,
                        color = colorScheme.onSurface
                    )
                }
            }

            if (isStopped) {
                Button(
                    onClick = onResumeClick,
                    shape = RoundedCornerShape(999.dp),
                    colors = ButtonDefaults.buttonColors(
                        containerColor = colorScheme.secondary,
                        contentColor = colorScheme.onSecondary
                    ),
                    modifier = Modifier
                        .fillMaxWidth()
                        .heightIn(min = NabdbotSpacing.minTouchTarget)
                ) {
                    Icon(imageVector = Icons.Rounded.PlayArrow, contentDescription = null)
                    Spacer(modifier = Modifier.width(NabdbotSpacing.sm))
                    Text(
                        text = if (isRtl) "استئناف العرض التجريبي" else "Resume Demo Plan",
                        style = MaterialTheme.typography.labelLarge
                    )
                }
            } else {
                Button(
                    onClick = onStopClick,
                    shape = RoundedCornerShape(999.dp),
                    colors = ButtonDefaults.buttonColors(
                        containerColor = colorScheme.error,
                        contentColor = colorScheme.onError
                    ),
                    modifier = Modifier
                        .fillMaxWidth()
                        .heightIn(min = NabdbotSpacing.minTouchTarget)
                ) {
                    Icon(imageVector = Icons.Rounded.Stop, contentDescription = null)
                    Spacer(modifier = Modifier.width(NabdbotSpacing.sm))
                    Text(
                        text = if (isRtl) "إيقاف التنفيذ" else "Stop Execution",
                        style = MaterialTheme.typography.labelLarge
                    )
                }
            }
        }
    }
}
